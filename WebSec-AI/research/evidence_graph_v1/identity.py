"""Finding identity, Nuclei alert analysis, and merge decision records.

Rules:
- Preserve every original ScannerAlert permanently.
- Exact byte-identical Nuclei JSONL lines are DUPLICATE_OF (envelope merge artifact).
- Distinct (template-id, matcher-name, matched-at) are separate CandidateFindings.
- Template-only collapse is NOT used as finding identity (under-counts header matchers).
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

from research.evidence_graph_v1.ids import evidence_fingerprint, stable_id


@dataclass
class AlertRecord:
    scanner: str
    line_index: int
    title: str
    severity: str | None
    confidence: str | float | None
    plugin_or_template: str | None
    matcher_name: str | None
    affected_url: str | None
    raw_text: str
    evidence_snippet: str
    identity_tuple: tuple[Any, ...]
    identity_basis: str
    line_fingerprint: str
    attributes: dict[str, Any] = field(default_factory=dict)

    @property
    def alert_key(self) -> str:
        return stable_id("alert", self.scanner, self.line_index, self.line_fingerprint)

    @property
    def finding_identity_key(self) -> str:
        return stable_id("findkey", self.scanner, self.identity_basis, list(self.identity_tuple))


@dataclass
class MergeDecision:
    decision_id: str
    kind: str  # exact_duplicate | keep_separate | related_family
    primary_alert_key: str
    secondary_alert_key: str | None
    justification: str
    identity_basis: str
    details: dict[str, Any] = field(default_factory=dict)


def parse_nuclei_alerts(stdout_text: str) -> tuple[list[AlertRecord], list[MergeDecision]]:
    """Parse Nuclei JSONL; emit all alerts + merge decisions for exact duplicates."""
    alerts: list[AlertRecord] = []
    decisions: list[MergeDecision] = []
    # First occurrence of each exact line fingerprint is canonical for DUPLICATE_OF.
    first_by_fp: dict[str, AlertRecord] = {}
    # Distinct finding identities (template, matcher, matched-at)
    first_by_identity: dict[str, AlertRecord] = {}

    for idx, line in enumerate(stdout_text.splitlines()):
        raw = line.strip()
        if not raw.startswith("{"):
            continue
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError:
            continue
        info = obj.get("info") or {}
        template = obj.get("template-id") or obj.get("templateID") or obj.get("template_id")
        matcher = obj.get("matcher-name") or obj.get("matcher_name")
        matched = obj.get("matched-at") or obj.get("matched_at") or obj.get("host") or obj.get("url")
        extracted = obj.get("extracted-results") or obj.get("extracted_results")
        title = info.get("name") or template or "nuclei match"
        severity = str(info.get("severity") or "info").lower()
        # Identity: distinct matcher under same template = distinct hypothesis
        identity_tuple = (template, matcher or "", matched or "")
        identity_basis = "nuclei:template_id+matcher_name+matched_at"
        fp = evidence_fingerprint(raw)
        rec = AlertRecord(
            scanner="nuclei_scan",
            line_index=idx,
            title=str(title),
            severity=severity,
            confidence=None,
            plugin_or_template=str(template) if template else None,
            matcher_name=str(matcher) if matcher else None,
            affected_url=str(matched) if matched else None,
            raw_text=raw,
            evidence_snippet=str(extracted or raw)[:500],
            identity_tuple=identity_tuple,
            identity_basis=identity_basis,
            line_fingerprint=fp,
            attributes={
                "template_id": template,
                "matcher_name": matcher,
                "matched_at": matched,
                "extracted_results": extracted,
                "type": obj.get("type"),
            },
        )
        alerts.append(rec)

        if fp in first_by_fp:
            primary = first_by_fp[fp]
            decisions.append(
                MergeDecision(
                    decision_id=stable_id("merge", "exact_dup", primary.alert_key, rec.alert_key),
                    kind="exact_duplicate",
                    primary_alert_key=primary.alert_key,
                    secondary_alert_key=rec.alert_key,
                    justification=(
                        "Exact byte-identical Nuclei JSONL line repeated in CAS envelope "
                        "(stdout merged with -o file). Same template, matcher, matched-at, evidence."
                    ),
                    identity_basis="nuclei:exact_line_sha256",
                    details={
                        "line_fingerprint": fp,
                        "primary_line_index": primary.line_index,
                        "secondary_line_index": rec.line_index,
                        "template_id": template,
                        "matcher_name": matcher,
                    },
                )
            )
        else:
            first_by_fp[fp] = rec

        ik = rec.finding_identity_key
        if ik in first_by_identity:
            # Same identity but not exact line? still same finding bucket
            primary = first_by_identity[ik]
            if fp != primary.line_fingerprint:
                decisions.append(
                    MergeDecision(
                        decision_id=stable_id("merge", "same_identity", primary.alert_key, rec.alert_key),
                        kind="exact_duplicate",
                        primary_alert_key=primary.alert_key,
                        secondary_alert_key=rec.alert_key,
                        justification="Same (template-id, matcher-name, matched-at) identity key.",
                        identity_basis=identity_basis,
                    )
                )
        else:
            first_by_identity[ik] = rec
            # Keep-separate vs template family is recorded for header matchers
            if template == "http-missing-security-headers" and matcher:
                decisions.append(
                    MergeDecision(
                        decision_id=stable_id("merge", "keep_sep", rec.alert_key, matcher),
                        kind="keep_separate",
                        primary_alert_key=rec.alert_key,
                        secondary_alert_key=None,
                        justification=(
                            f"Distinct missing-header matcher '{matcher}' is a separate "
                            "underlying hypothesis from other http-missing-security-headers matchers; "
                            "not collapsed to template-only identity."
                        ),
                        identity_basis=identity_basis,
                        details={"template_id": template, "matcher_name": matcher, "matched_at": matched},
                    )
                )

    # Template-family RELATED (not merge) notes for reporting
    by_template: dict[str, list[AlertRecord]] = {}
    for a in first_by_fp.values():
        tid = a.plugin_or_template or ""
        by_template.setdefault(tid, []).append(a)
    for tid, group in by_template.items():
        if len(group) < 2:
            continue
        canonical = group[0]
        for other in group[1:]:
            decisions.append(
                MergeDecision(
                    decision_id=stable_id("merge", "family", canonical.alert_key, other.alert_key),
                    kind="related_family",
                    primary_alert_key=canonical.alert_key,
                    secondary_alert_key=other.alert_key,
                    justification=(
                        f"Same Nuclei template-id '{tid}' but different matcher/identity; "
                        "RELATED_TO family only — not DUPLICATE_OF."
                    ),
                    identity_basis="nuclei:template_id_family",
                    details={"template_id": tid},
                )
            )

    return alerts, decisions


def parse_zap_alerts(stdout_text: str) -> list[AlertRecord]:
    try:
        data = json.loads(stdout_text)
    except json.JSONDecodeError:
        return []
    alerts_raw = data.get("alerts") or []
    out: list[AlertRecord] = []
    for idx, a in enumerate(alerts_raw):
        plugin = str(a.get("alertRef") or a.get("pluginId") or "")
        url = a.get("url") or ""
        title = a.get("alert") or "ZAP alert"
        raw = json.dumps(a, sort_keys=True)
        identity_tuple = (plugin, url, title)
        out.append(
            AlertRecord(
                scanner="zap_passive_or_active",
                line_index=idx,
                title=str(title),
                severity=str(a.get("risk") or "Informational"),
                confidence=a.get("confidence"),
                plugin_or_template=plugin or None,
                matcher_name=None,
                affected_url=str(url) if url else None,
                raw_text=raw,
                evidence_snippet=str(a.get("evidence") or "")[:500],
                identity_tuple=identity_tuple,
                identity_basis="zap:plugin+url+title",
                line_fingerprint=evidence_fingerprint(raw),
                attributes={"pluginId": a.get("pluginId"), "alertRef": a.get("alertRef"), "cweid": a.get("cweid")},
            )
        )
    return out


def parse_nmap_alerts(stdout_text: str, host: str, port: int) -> list[AlertRecord]:
    open_hit = "open" in stdout_text.lower()
    title = f"TCP service observation on {host}:{port}"
    raw = stdout_text
    return [
        AlertRecord(
            scanner="nmap_scan",
            line_index=0,
            title=title,
            severity="info",
            confidence=0.9 if open_hit else 0.4,
            plugin_or_template="nmap_port_service",
            matcher_name=None,
            affected_url=f"{host}:{port}",
            raw_text=raw[:4000],
            evidence_snippet=raw[:500],
            identity_tuple=("nmap", host, port),
            identity_basis="nmap:host+port",
            line_fingerprint=evidence_fingerprint(raw),
            attributes={"host": host, "port": port, "open_mentioned": open_hit},
        )
    ]


def parse_nikto_alerts(stdout_text: str, target: str) -> list[AlertRecord]:
    out: list[AlertRecord] = []
    for idx, ln in enumerate(stdout_text.splitlines()):
        s = ln.strip()
        if not s.startswith("+"):
            continue
        if "retrieved" in s.lower():
            continue
        fp = evidence_fingerprint(s)
        out.append(
            AlertRecord(
                scanner="nikto_scan",
                line_index=idx,
                title=s[:200],
                severity="info",
                confidence=0.35,
                plugin_or_template="nikto_line",
                matcher_name=None,
                affected_url=target,
                raw_text=s,
                evidence_snippet=s[:500],
                identity_tuple=("nikto", fp),
                identity_basis="nikto:line_sha256",
                line_fingerprint=fp,
                attributes={"noise_likely": _nikto_noise(s)},
            )
        )
    return out


def _nikto_noise(line: str) -> bool:
    low = line.lower()
    noise_markers = (
        "target ip",
        "target hostname",
        "target port",
        "start time",
        "end time",
        "server:",
        "no cgi",
        "cookie",
    )
    # Header/meta lines are often insufficient as vulns
    return any(m in low for m in noise_markers) or len(line) < 12


def nuclei_summary(alerts: list[AlertRecord], decisions: list[MergeDecision]) -> dict[str, Any]:
    exact_dups = [d for d in decisions if d.kind == "exact_duplicate"]
    keep = [d for d in decisions if d.kind == "keep_separate"]
    unique_lines = {a.line_fingerprint for a in alerts}
    unique_ids = {a.finding_identity_key for a in alerts}
    templates = {a.plugin_or_template for a in alerts}
    return {
        "envelope_alert_lines": len(alerts),
        "unique_exact_lines": len(unique_lines),
        "unique_finding_identities": len(unique_ids),
        "unique_templates": len(templates),
        "exact_duplicate_decisions": len(exact_dups),
        "keep_separate_decisions": len(keep),
        "templates": sorted(t for t in templates if t),
        "note": (
            "Post-audit '5 unique' counted template-id(+matched-at) only and under-counted "
            "distinct matcher hypotheses under http-missing-security-headers (10 matchers)."
        ),
    }
