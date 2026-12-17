#!/usr/bin/env python3
"""Deterministic verification of cyber IDs/labels against retrieved evidence."""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

from research.rag.retrieve import BENCH_RE, CVE_RE, CWE_RE, TECH_RE

CAT_RE = re.compile(
    r"\b(cmdi|sqli|xss|pathtraver|ldapi|xpathi|trustbound|hashing|crypto|securecookie|weakrand)\b",
    re.I,
)
UNSW_CAT_RE = re.compile(
    r"\b(Normal|Backdoor|Analysis|Fuzzers|Shellcode|Reconnaissance|Exploits|DoS|Worms|Generic)\b",
    re.I,
)


def _norm_cat(value: str | None) -> str | None:
    if not value:
        return None
    return str(value).strip().lower()


def _uniq(xs: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for x in xs:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out


def detect_evidence_conflicts(docs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Flag conflicting authoritative fields across retrieved records for the same ID."""
    conflicts: list[dict[str, Any]] = []
    cve_cwes: dict[str, dict[str, set[str]]] = {}
    owasp_cats: dict[str, dict[str, set[str]]] = {}
    unsw_cats: dict[str, dict[str, set[str]]] = {}
    tech_names: dict[str, dict[str, set[str]]] = {}

    for doc in docs:
        labels = doc.get("labels") or {}
        ref = doc.get("source_ref") or {}
        src = doc.get("source")
        sid = ref.get("source_record_id") or doc.get("doc_id")
        if src == "nvd_cve":
            cve = (labels.get("cve_id") or "").upper()
            if cve:
                cve_cwes.setdefault(cve, {}).setdefault(str(sid), set()).update(
                    str(x).upper() for x in (labels.get("cwe_ids") or [])
                )
        elif src == "owasp_benchmark":
            test = str(labels.get("test_name") or "").strip()
            cat = _norm_cat(labels.get("category"))
            if test and cat:
                owasp_cats.setdefault(test.lower(), {}).setdefault(str(sid), set()).add(cat)
        elif src == "unsw_nb15":
            rid = str(labels.get("row_id") or sid)
            cat = labels.get("attack_cat")
            if rid and cat is not None:
                unsw_cats.setdefault(rid, {}).setdefault(str(sid), set()).add(str(cat))
        elif src == "mitre_attack":
            name = labels.get("name")
            for tid in labels.get("technique_ids") or []:
                if name:
                    tech_names.setdefault(str(tid).upper(), {}).setdefault(str(sid), set()).add(str(name))

    def _multi_value_conflicts(bucket: dict[str, dict[str, set[str]]], kind: str) -> None:
        for key, by_sid in bucket.items():
            union: set[str] = set()
            for vals in by_sid.values():
                union |= vals
            # conflict if different source records disagree on the value set
            value_sets = {frozenset(v) for v in by_sid.values()}
            if len(value_sets) > 1:
                conflicts.append(
                    {
                        "type": kind,
                        "key": key,
                        "status": "conflicting_evidence",
                        "variants": {sid: sorted(vals) for sid, vals in by_sid.items()},
                    }
                )

    _multi_value_conflicts(cve_cwes, "cve_cwe_conflict")
    _multi_value_conflicts(owasp_cats, "owasp_category_conflict")
    _multi_value_conflicts(unsw_cats, "unsw_attack_cat_conflict")
    _multi_value_conflicts(tech_names, "technique_name_conflict")
    return conflicts


def build_authority(docs: list[dict[str, Any]]) -> dict[str, Any]:
    auth: dict[str, Any] = {
        "cve_ids": set(),
        "cwe_by_cve": {},
        "cwe_ids": set(),
        "techniques": {},
        "owasp": {},
        "unsw": {},
        "docs": [],
    }
    for doc in docs:
        labels = doc.get("labels") or {}
        ref = doc.get("source_ref") or {}
        auth["docs"].append(
            {
                "doc_id": doc.get("doc_id"),
                "source": doc.get("source"),
                "source_record_id": ref.get("source_record_id"),
                "path": ref.get("path"),
                "match": doc.get("match"),
            }
        )
        if doc.get("source") == "nvd_cve":
            cve = (labels.get("cve_id") or "").upper()
            if cve:
                auth["cve_ids"].add(cve)
                cwes = {str(x).upper() for x in (labels.get("cwe_ids") or [])}
                auth["cwe_by_cve"].setdefault(cve, set()).update(cwes)
                auth["cwe_ids"].update(cwes)
        elif doc.get("source") in {"cwe", "cwe_mapping"}:
            cwe = (labels.get("cwe_id") or "").upper()
            if cwe:
                auth["cwe_ids"].add(cwe)
        elif doc.get("source") == "mitre_attack":
            name = labels.get("name")
            for tid in labels.get("technique_ids") or []:
                auth["techniques"][str(tid).upper()] = name
        elif doc.get("source") == "owasp_benchmark":
            test = str(labels.get("test_name") or "").strip()
            if test:
                auth["owasp"][test] = {
                    "category": _norm_cat(labels.get("category")),
                    "cwe_ids": [str(x).upper() for x in (labels.get("cwe_ids") or [])],
                    "is_vulnerable": labels.get("is_vulnerable"),
                    "source_record_id": ref.get("source_record_id"),
                }
                auth["cwe_ids"].update(auth["owasp"][test]["cwe_ids"])
        elif doc.get("source") == "unsw_nb15":
            rid = str(labels.get("row_id") or ref.get("source_record_id") or "")
            if rid:
                auth["unsw"][rid] = {
                    "attack_cat": labels.get("attack_cat"),
                    "label": labels.get("label"),
                    "official_split": labels.get("official_split"),
                    "source_record_id": ref.get("source_record_id"),
                }
        elif doc.get("source") == "unsw_nb15_category":
            cat = labels.get("attack_cat")
            if cat:
                auth["unsw"][f"category:{cat}"] = {
                    "attack_cat": cat,
                    "source_record_id": ref.get("source_record_id"),
                }
    auth["cve_ids"] = sorted(auth["cve_ids"])
    auth["cwe_ids"] = sorted(auth["cwe_ids"])
    auth["cwe_by_cve"] = {k: sorted(v) for k, v in auth["cwe_by_cve"].items()}
    return auth


def extract_claims(text: str) -> dict[str, Any]:
    return {
        "cve_ids": _uniq([m.group(0).upper() for m in CVE_RE.finditer(text or "")]),
        "cwe_ids": _uniq([m.group(0).upper() for m in CWE_RE.finditer(text or "")]),
        "technique_ids": _uniq([m.group(0).upper() for m in TECH_RE.finditer(text or "")]),
        "benchmark_tests": _uniq([m.group(0) for m in BENCH_RE.finditer(text or "")]),
        "categories": _uniq([m.group(0).lower() for m in CAT_RE.finditer(text or "")]),
        "unsw_cats": _uniq([m.group(0) for m in UNSW_CAT_RE.finditer(text or "")]),
    }


def verify_completion(
    completion: str,
    retrieved_docs: list[dict[str, Any]],
    *,
    query_ids: list[str] | None = None,
) -> dict[str, Any]:
    conflicts = detect_evidence_conflicts(retrieved_docs)
    auth = build_authority(retrieved_docs)
    claims = extract_claims(completion)
    checks: list[dict[str, Any]] = []

    if conflicts:
        for c in conflicts:
            checks.append(
                {
                    "claim": c.get("key"),
                    "type": c.get("type"),
                    "status": "conflicting_evidence",
                    "variants": c.get("variants"),
                }
            )

    # Missing evidence for requested exact IDs
    for qid in query_ids or []:
        q = qid.upper()
        if q.startswith("CVE-") and q not in auth["cve_ids"]:
            checks.append(
                {
                    "claim": q,
                    "type": "requested_cve",
                    "status": "insufficient_evidence",
                    "reason": "CVE not present in retrieved evidence",
                }
            )
        elif q.startswith("CWE-") and q not in auth["cwe_ids"]:
            checks.append(
                {
                    "claim": q,
                    "type": "requested_cwe",
                    "status": "insufficient_evidence",
                    "reason": "CWE not present in retrieved evidence",
                }
            )
        elif TECH_RE.fullmatch(q) and q not in auth["techniques"]:
            checks.append(
                {
                    "claim": q,
                    "type": "requested_technique",
                    "status": "insufficient_evidence",
                    "reason": "Technique not present in retrieved evidence",
                }
            )

    if not retrieved_docs and (query_ids or claims["cve_ids"] or claims["cwe_ids"] or claims["technique_ids"]):
        return {
            "overall": "insufficient_evidence",
            "claims": claims,
            "authority_summary": {
                "cve_ids": [],
                "cwe_ids": [],
                "techniques": {},
                "owasp_tests": [],
                "unsw": {},
                "docs": [],
            },
            "checks": [
                {
                    "claim": "(query)",
                    "type": "retrieval",
                    "status": "insufficient_evidence",
                    "reason": "No supporting records retrieved",
                }
            ],
            "conflicts": conflicts,
        }

    for cve in claims["cve_ids"]:
        if cve in auth["cve_ids"]:
            checks.append({"claim": cve, "type": "cve_id", "status": "verified", "source": "nvd_cve"})
        else:
            checks.append(
                {
                    "claim": cve,
                    "type": "cve_id",
                    "status": "unsupported",
                    "reason": "CVE not present in retrieved evidence",
                }
            )

    for cwe in claims["cwe_ids"]:
        if cwe in auth["cwe_ids"]:
            checks.append({"claim": cwe, "type": "cwe_id", "status": "verified", "source": "retrieved"})
        else:
            checks.append(
                {
                    "claim": cwe,
                    "type": "cwe_id",
                    "status": "unsupported",
                    "reason": "CWE not present in retrieved evidence",
                }
            )

    for cve in claims["cve_ids"]:
        allowed = set(auth["cwe_by_cve"].get(cve) or [])
        if not allowed:
            continue
        for cwe in claims["cwe_ids"]:
            if cwe in allowed:
                checks.append(
                    {
                        "claim": f"{cve}->{cwe}",
                        "type": "cve_cwe_link",
                        "status": "verified",
                        "source": "nvd_cve",
                    }
                )
            else:
                checks.append(
                    {
                        "claim": f"{cve}->{cwe}",
                        "type": "cve_cwe_link",
                        "status": "contradicted",
                        "reason": f"NVD lists {sorted(allowed)} for {cve}",
                        "expected": sorted(allowed),
                    }
                )

    for tid in claims["technique_ids"]:
        if tid in auth["techniques"]:
            checks.append(
                {
                    "claim": tid,
                    "type": "technique_id",
                    "status": "verified",
                    "source": "mitre_attack",
                    "name": auth["techniques"][tid],
                }
            )
            name = (auth["techniques"][tid] or "").lower()
            if name and name not in (completion or "").lower():
                checks.append(
                    {
                        "claim": tid,
                        "type": "technique_name",
                        "status": "warn_name_missing",
                        "expected_name": auth["techniques"][tid],
                    }
                )
        else:
            checks.append(
                {
                    "claim": tid,
                    "type": "technique_id",
                    "status": "unsupported",
                    "reason": "Technique not in retrieved evidence",
                }
            )

    for test in claims["benchmark_tests"]:
        meta = None
        resolved = test
        for k, v in auth["owasp"].items():
            if k.lower() == test.lower():
                meta = v
                resolved = k
                break
        if not meta:
            checks.append(
                {
                    "claim": test,
                    "type": "owasp_test",
                    "status": "unsupported",
                    "reason": "Benchmark test not in retrieved evidence",
                }
            )
            continue
        checks.append(
            {
                "claim": resolved,
                "type": "owasp_test",
                "status": "verified",
                "source": "owasp_benchmark",
                "source_record_id": meta.get("source_record_id"),
            }
        )
        expected_cat = meta.get("category")
        claimed_cats = claims["categories"]
        if expected_cat and claimed_cats:
            if expected_cat in claimed_cats:
                checks.append(
                    {
                        "claim": f"{resolved}:{expected_cat}",
                        "type": "owasp_category",
                        "status": "verified",
                        "source": "owasp_benchmark",
                    }
                )
            else:
                checks.append(
                    {
                        "claim": f"{resolved}:{claimed_cats}",
                        "type": "owasp_category",
                        "status": "contradicted",
                        "expected": expected_cat,
                    }
                )
        expected_cwes = set(meta.get("cwe_ids") or [])
        claimed_cwes = set(claims["cwe_ids"])
        if expected_cwes and claimed_cwes:
            inter = claimed_cwes & expected_cwes
            if inter:
                checks.append(
                    {
                        "claim": f"{resolved}:{sorted(inter)}",
                        "type": "owasp_cwe",
                        "status": "verified",
                        "source": "owasp_benchmark",
                    }
                )
            else:
                checks.append(
                    {
                        "claim": f"{resolved}:{sorted(claimed_cwes)}",
                        "type": "owasp_cwe",
                        "status": "contradicted",
                        "expected": sorted(expected_cwes),
                    }
                )

    # UNSW attack category claims vs retrieved rows
    if auth["unsw"] and claims["unsw_cats"]:
        row_cats = {
            str(v.get("attack_cat"))
            for k, v in auth["unsw"].items()
            if not str(k).startswith("category:") and v.get("attack_cat") is not None
        }
        if row_cats:
            for cat in claims["unsw_cats"]:
                if any(cat.lower() == rc.lower() for rc in row_cats):
                    checks.append(
                        {
                            "claim": cat,
                            "type": "unsw_attack_cat",
                            "status": "verified",
                            "source": "unsw_nb15",
                        }
                    )
                else:
                    checks.append(
                        {
                            "claim": cat,
                            "type": "unsw_attack_cat",
                            "status": "contradicted",
                            "expected": sorted(row_cats),
                        }
                    )

    statuses = [c["status"] for c in checks]
    if any(s == "conflicting_evidence" for s in statuses):
        overall = "conflicting_evidence"
    elif any(s == "contradicted" for s in statuses):
        overall = "contradicted"
    elif any(s == "insufficient_evidence" for s in statuses) and not any(s == "verified" for s in statuses):
        overall = "insufficient_evidence"
    elif checks and all(s in {"verified", "warn_name_missing"} for s in statuses):
        overall = "verified"
    elif not checks:
        overall = "no_claims"
    elif any(s == "verified" for s in statuses) and any(
        s in {"unsupported", "insufficient_evidence"} for s in statuses
    ):
        overall = "partial"
    else:
        overall = "unsupported"

    return {
        "overall": overall,
        "claims": claims,
        "authority_summary": {
            "cve_ids": auth["cve_ids"],
            "cwe_ids": auth["cwe_ids"],
            "techniques": auth["techniques"],
            "owasp_tests": list(auth["owasp"].keys()),
            "unsw": auth["unsw"],
            "docs": auth["docs"],
        },
        "checks": checks,
        "conflicts": conflicts,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--completion", required=True)
    parser.add_argument("--retrieved-json", required=True)
    args = parser.parse_args()
    docs = json.loads(Path(args.retrieved_json).read_text(encoding="utf-8"))
    print(json.dumps(verify_completion(args.completion, docs), indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
