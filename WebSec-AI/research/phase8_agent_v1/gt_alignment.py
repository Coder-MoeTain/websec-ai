"""Phase 12 — Align scanner/agent findings to sealed vuln_shop ground truth."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any


def load_ground_truth(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        rows.append(json.loads(line))
    return rows


def _blob(finding: dict[str, Any]) -> str:
    parts = [
        str(finding.get("title") or ""),
        str(finding.get("detection_type") or ""),
        str(finding.get("tool_id") or ""),
        str(finding.get("target") or ""),
        str(finding.get("endpoint") or ""),
        json.dumps(finding.get("details") or {}, ensure_ascii=False),
    ]
    return " ".join(parts).lower()


def match_finding_to_gt(
    finding: dict[str, Any],
    gt_rows: list[dict[str, Any]],
) -> list[str]:
    """Return matched GT ids using deterministic keyword/endpoint rules."""
    blob = _blob(finding)
    matched: list[str] = []
    for gt in gt_rows:
        gid = gt["gt_id"]
        keywords = [k.lower() for k in (gt.get("match_keywords") or [])]
        endpoints = [e.lower() for e in (gt.get("endpoints") or [])]
        hit_kw = any(k in blob for k in keywords) if keywords else False
        hit_ep = any(e in blob for e in endpoints) if endpoints else False
        # Misconfig/header findings map to A05 when templates mention cookie/security-header
        if gt.get("owasp_id") == "A05" and any(
            x in blob
            for x in (
                "cookie",
                "secure",
                "httponly",
                "x-frame",
                "csp",
                "misconfiguration",
                "security header",
                "missing",
            )
        ):
            hit_kw = True
        if hit_kw or hit_ep:
            matched.append(gid)
    return matched


def score_findings_against_gt(
    findings: list[dict[str, Any]],
    gt_rows: list[dict[str, Any]],
) -> dict[str, Any]:
    """Precision/Recall/F1 treating GT ids as the positive class set."""
    gt_ids = {g["gt_id"] for g in gt_rows if g.get("in_scope_for_passive_agent")}
    # Also keep full set for reporting
    all_gt = {g["gt_id"] for g in gt_rows}

    tp_ids: set[str] = set()
    fp = 0
    pred_links: list[dict[str, Any]] = []
    for f in findings:
        if f.get("detection_type") == "execution_record":
            continue
        m = match_finding_to_gt(f, gt_rows)
        pred_links.append(
            {
                "finding_id": f.get("finding_id"),
                "detection_type": f.get("detection_type"),
                "title": f.get("title"),
                "matched_gt_ids": m,
            }
        )
        if m:
            tp_ids.update(m)
        else:
            # Informational open_port alone is not counted as FP against OWASP GT
            if f.get("detection_type") in {"open_port"}:
                continue
            fp += 1

    # Passive-agent scope: only GT marked in_scope_for_passive_agent expected
    scoped = gt_ids or all_gt
    tp = len(tp_ids & scoped)
    fn = len(scoped - tp_ids)
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    return {
        "n_findings_scored": sum(
            1 for f in findings if f.get("detection_type") != "execution_record"
        ),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
        "matched_gt_ids": sorted(tp_ids),
        "missed_gt_ids": sorted(scoped - tp_ids),
        "prediction_links": pred_links,
        "scoped_gt_ids": sorted(scoped),
    }


def cohen_kappa(y1: list[str], y2: list[str]) -> float | None:
    if not y1 or len(y1) != len(y2):
        return None
    n = len(y1)
    agree = sum(1 for a, b in zip(y1, y2) if a == b)
    po = agree / n
    labels = sorted(set(y1) | set(y2))
    pe = 0.0
    for lab in labels:
        p1 = sum(1 for a in y1 if a == lab) / n
        p2 = sum(1 for b in y2 if b == lab) / n
        pe += p1 * p2
    if pe == 1.0:
        return 1.0
    return round((po - pe) / (1 - pe), 4)
