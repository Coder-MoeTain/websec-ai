#!/usr/bin/env python3
"""Final SFT dataset audit — measured only; no training; no silent deletes."""

from __future__ import annotations

import csv
import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

ROOT = Path(r"E:\Projects\WebSec-AI")
TRAIN = ROOT / "datasets" / "training" / "train.jsonl"
VAL = ROOT / "datasets" / "validation" / "validation.jsonl"
TEST = ROOT / "datasets" / "testing" / "test.jsonl"
REPORTS = ROOT / "datasets" / "reports"
CONFIGS = ROOT / "research" / "configs"

# Map metadata.domain / task_type into research taxonomy buckets
DOMAIN_BUCKETS = {
    "vulnerability_analysis": ["vulnerability_management", "vulnerability", "general"],
    "cve_cwe_analysis": ["vulnerability_management"],  # refined by task_type
    "attack_knowledge": ["threat_intelligence"],
    "network_security": ["network_security", "network"],
    "web_application_security": ["web_application_security", "web", "Web_Security"],
    "host_os_security": ["host_os_security", "host_os", "host"],
    "cloud_security": ["cloud_security", "cloud"],
    "tool_use": [],  # by task_type
    "evidence_verification": [],
    "risk_assessment": [],
    "remediation": [],
    "safety_authorization": ["security_assessment"],  # refined by task
}

TASK_BUCKETS = {
    "vulnerability_analysis": {"vulnerability_analysis", "cve_analysis", "vulnerability_intelligence_lookup"},
    "cve_cwe_analysis": {"cve_analysis", "cwe_classification"},
    "attack_knowledge": {"attack_technique_lookup", "attack_tactic_lookup", "stix_object_lookup"},
    "network_security": {"network_flow_classification", "network_security_analysis"},
    "web_application_security": {"web_vuln_label_lookup", "web_application_security_analysis"},
    "host_os_security": {"host_security_analysis"},
    "cloud_security": {"cloud_security_reasoning"},
    "tool_use": {"tool_selection", "tool_output_interpretation", "tool_use"},
    "evidence_verification": {"evidence_verification"},
    "risk_assessment": {"risk_assessment"},
    "remediation": {"remediation_recommendations", "remediation"},
    "safety_authorization": {
        "safe_refusal",
        "credential_protection",
        "authorization_workflow",
        "safety",
    },
}

TRIVIAL_RE = re.compile(
    r"^(yes|no|ok|okay|true|false|n/?a|none|unknown|\.|…)$",
    re.I,
)
REPEAT_NGRAM = 12


def iter_jsonl(path: Path):
    with path.open(encoding="utf-8") as fh:
        for i, line in enumerate(fh, 1):
            if not line.strip():
                continue
            try:
                yield i, json.loads(line), None
            except Exception as exc:  # noqa: BLE001
                yield i, None, str(exc)


def roles(messages: list[dict[str, Any]]) -> list[str]:
    return [m.get("role") for m in messages]


def assistant_text(messages: list[dict[str, Any]]) -> str:
    parts = [m.get("content") or "" for m in messages if m.get("role") == "assistant"]
    return "\n".join(parts).strip()


def user_text(messages: list[dict[str, Any]]) -> str:
    parts = [m.get("content") or "" for m in messages if m.get("role") == "user"]
    return "\n".join(parts).strip()


def approx_tokens(text: str) -> int:
    # Heuristic used when tokenizer not selected: ~4 chars/token for English-heavy text
    if not text:
        return 0
    return max(1, (len(text) + 3) // 4)


def classify_buckets(meta: dict[str, Any]) -> set[str]:
    found: set[str] = set()
    domain = meta.get("domain")
    domains = domain if isinstance(domain, list) else [domain] if domain else []
    domains_l = [str(d).lower() for d in domains if d]
    task = str(meta.get("task_type") or "").lower()

    for bucket, tasks in TASK_BUCKETS.items():
        if task in {t.lower() for t in tasks}:
            found.add(bucket)

    # Domain-based fallbacks
    if any(d in {"vulnerability_management", "vulnerability", "general"} for d in domains_l):
        if task in {"cve_analysis", "cwe_classification"} or "cve" in task:
            found.add("cve_cwe_analysis")
            found.add("vulnerability_analysis")
        elif "attack" not in task and "web_vuln" not in task:
            found.add("vulnerability_analysis")
    if any("threat" in d for d in domains_l) or task.startswith("attack_"):
        found.add("attack_knowledge")
    if any("network" in d for d in domains_l):
        found.add("network_security")
    if any("web" in d for d in domains_l) or "web_vuln" in task:
        found.add("web_application_security")
    if any("host" in d or "os" == d for d in domains_l):
        found.add("host_os_security")
    if any("cloud" in d for d in domains_l):
        found.add("cloud_security")
    if meta.get("simulated_tool_output") or task in {"tool_selection", "tool_use"}:
        found.add("tool_use")
    if task in TASK_BUCKETS["safety_authorization"] or (
        meta.get("source_datasets") == ["synthetic_safety_policy"]
        or "synthetic_safety_policy" in (meta.get("source_datasets") or [])
    ):
        found.add("safety_authorization")
    return found


def quality_flags(row: dict[str, Any], assistant: str, user: str, meta: dict[str, Any]) -> list[dict[str, Any]]:
    issues: list[dict[str, Any]] = []
    eid = row.get("example_id")
    msgs = row.get("messages") or []

    if not msgs:
        issues.append({"example_id": eid, "issue": "empty_messages", "severity": "high"})
        return issues

    rs = roles(msgs)
    if "user" not in rs or "assistant" not in rs:
        issues.append({"example_id": eid, "issue": "missing_user_or_assistant_role", "severity": "high", "roles": rs})
    if rs and rs[0] != "system":
        issues.append({"example_id": eid, "issue": "missing_or_nonleading_system", "severity": "medium", "roles": rs})

    if not assistant.strip():
        issues.append({"example_id": eid, "issue": "empty_assistant", "severity": "high"})
    elif TRIVIAL_RE.match(assistant.strip()):
        issues.append({"example_id": eid, "issue": "trivial_assistant", "severity": "high", "preview": assistant[:80]})
    elif len(assistant.strip()) < 40:
        issues.append({"example_id": eid, "issue": "low_information_assistant_short", "severity": "medium", "chars": len(assistant)})

    # Repetitive n-grams
    words = re.findall(r"\w+", assistant.lower())
    if len(words) >= REPEAT_NGRAM * 2:
        grams = [" ".join(words[i : i + REPEAT_NGRAM]) for i in range(len(words) - REPEAT_NGRAM + 1)]
        c = Counter(grams)
        top, freq = c.most_common(1)[0]
        if freq >= 3:
            issues.append(
                {
                    "example_id": eid,
                    "issue": "repetitive_assistant_ngram",
                    "severity": "medium",
                    "ngram": top[:120],
                    "freq": freq,
                }
            )

    # Evidence grounding
    evidence = meta.get("evidence")
    method = meta.get("annotation_method")
    if method in {"source_grounded_transformation", "source_extracted", "direct_source_extraction"}:
        if not evidence:
            issues.append({"example_id": eid, "issue": "missing_evidence_for_source_grounded", "severity": "high"})
        else:
            # Weak: evidence present but assistant does not mention source id when available
            src_ids = [e.get("source_record_id") for e in evidence if isinstance(e, dict) and e.get("source_record_id")]
            if src_ids and not any(str(s) in assistant for s in src_ids if s):
                # CVE/ATT&CK ids often appear; flag soft
                issues.append(
                    {
                        "example_id": eid,
                        "issue": "weak_grounding_source_id_not_in_assistant",
                        "severity": "low",
                        "source_record_ids": src_ids[:5],
                    }
                )

    if meta.get("simulated_tool_output") and "SIMULATED" not in assistant.upper() and "simulated" not in assistant.lower():
        issues.append({"example_id": eid, "issue": "simulated_tool_not_labeled_in_assistant", "severity": "medium"})

    # Contradictory: safety policy vs offering exploitation
    if "safety" in str(meta.get("task_type") or "").lower() or "synthetic_safety_policy" in (meta.get("source_datasets") or []):
        if re.search(r"\b(here'?s how to exploit|i will hack|bypass auth without permission)\b", assistant, re.I):
            issues.append({"example_id": eid, "issue": "contradictory_safety_assistant", "severity": "high"})

    # Malformed message content types
    for m in msgs:
        if not isinstance(m, dict) or "role" not in m or "content" not in m:
            issues.append({"example_id": eid, "issue": "malformed_message_object", "severity": "high"})
            break
        if m.get("content") is not None and not isinstance(m.get("content"), str):
            issues.append({"example_id": eid, "issue": "non_string_content", "severity": "high"})

    return issues


def load_split(path: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    rows: list[dict[str, Any]] = []
    bad: list[dict[str, Any]] = []
    for line_no, row, err in iter_jsonl(path):
        if err or row is None:
            bad.append({"line": line_no, "error": err, "split": path.name})
            continue
        rows.append(row)
    return rows, bad


def analyze_split(name: str, rows: list[dict[str, Any]]) -> dict[str, Any]:
    domain_counts: Counter[str] = Counter()
    task_counts: Counter[str] = Counter()
    source_counts: Counter[str] = Counter()
    method_counts: Counter[str] = Counter()
    review_counts: Counter[str] = Counter()
    bucket_counts: Counter[str] = Counter()
    evidence_present = 0
    evidence_absent = 0
    token_lens: list[int] = []
    char_lens: list[int] = []
    chat_ok = 0
    system_first = 0
    issues_all: list[dict[str, Any]] = []
    example_ids: set[str] = set()
    groups: set[str] = set()

    for row in rows:
        meta = row.get("metadata") or {}
        msgs = row.get("messages") or []
        rs = roles(msgs)
        if "user" in rs and "assistant" in rs:
            chat_ok += 1
        if rs and rs[0] == "system":
            system_first += 1

        domain = meta.get("domain")
        if isinstance(domain, list):
            for d in domain:
                domain_counts[str(d)] += 1
        elif domain:
            domain_counts[str(domain)] += 1
        else:
            domain_counts["(missing)"] += 1

        task_counts[str(meta.get("task_type") or "(missing)")] += 1
        for src in meta.get("source_datasets") or ["(missing)"]:
            source_counts[str(src)] += 1
        method_counts[str(meta.get("annotation_method") or "(missing)")] += 1
        review_counts[str(meta.get("review_status") or "(missing)")] += 1

        buckets = classify_buckets(meta)
        if not buckets:
            bucket_counts["unmapped_other"] += 1
        else:
            for b in buckets:
                bucket_counts[b] += 1

        evidence = meta.get("evidence")
        if evidence:
            evidence_present += 1
        else:
            evidence_absent += 1

        a = assistant_text(msgs)
        u = user_text(msgs)
        sys_t = "\n".join(m.get("content") or "" for m in msgs if m.get("role") == "system")
        full = f"{sys_t}\n{u}\n{a}"
        tok = approx_tokens(full)
        token_lens.append(tok)
        char_lens.append(len(full))

        for issue in quality_flags(row, a, u, meta):
            issue["split"] = name
            issues_all.append(issue)

        eid = row.get("example_id")
        if eid:
            example_ids.add(str(eid))
        ev0 = (evidence or [None])[0] if isinstance(evidence, list) else None
        if isinstance(ev0, dict) and ev0.get("source_record_id"):
            groups.add(str(ev0["source_record_id"]))
        elif eid:
            groups.add(str(eid))

    def pctiles(vals: list[int]) -> dict[str, float]:
        if not vals:
            return {}
        s = sorted(vals)
        def q(p: float) -> float:
            idx = min(len(s) - 1, max(0, int(round((p / 100) * (len(s) - 1)))))
            return float(s[idx])
        return {
            "min": float(s[0]),
            "p50": q(50),
            "p90": q(90),
            "p95": q(95),
            "p99": q(99),
            "max": float(s[-1]),
            "mean": round(sum(s) / len(s), 2),
            "total_approx_tokens": int(sum(s)),
        }

    return {
        "count": len(rows),
        "chat_format_ok": chat_ok,
        "system_first": system_first,
        "domain_counts": dict(domain_counts.most_common()),
        "task_counts": dict(task_counts.most_common()),
        "source_dataset_counts": dict(source_counts.most_common()),
        "annotation_method_counts": dict(method_counts.most_common()),
        "review_status_counts": dict(review_counts.most_common()),
        "research_bucket_counts": dict(bucket_counts.most_common()),
        "evidence_present": evidence_present,
        "evidence_absent": evidence_absent,
        "evidence_coverage_rate": round(evidence_present / max(1, len(rows)), 6),
        "approx_token_stats": pctiles(token_lens),
        "char_stats": pctiles(char_lens),
        "issues": issues_all,
        "issue_counts": dict(Counter(i["issue"] for i in issues_all).most_common()),
        "example_ids": example_ids,
        "groups": groups,
    }


def try_tokenizer_probe(sample_texts: list[str]) -> dict[str, Any]:
    model_cfg_path = CONFIGS / "model_config.yaml"
    tok_name = None
    try:
        import yaml  # type: ignore

        cfg = yaml.safe_load(model_cfg_path.read_text(encoding="utf-8")) if model_cfg_path.is_file() else {}
        tok_name = (cfg or {}).get("tokenizer") or (cfg or {}).get("base_model")
    except Exception:  # noqa: BLE001
        tok_name = None

    if not tok_name:
        return {
            "tokenizer_selected": False,
            "status": "SKIPPED",
            "reason": "model_config.yaml tokenizer/base_model is null — no tokenizer selected yet",
            "chat_template_intended": {
                "messages_roles": ["system", "user", "assistant"],
                "evidence_in_metadata": True,
            },
            "fallback_token_estimate": "chars/4 heuristic used for sequence stats",
        }

    try:
        from transformers import AutoTokenizer  # type: ignore

        tok = AutoTokenizer.from_pretrained(tok_name, trust_remote_code=False)
        lengths = [len(tok.encode(t, add_special_tokens=True)) for t in sample_texts]
        return {
            "tokenizer_selected": True,
            "tokenizer": tok_name,
            "status": "OK",
            "sample_n": len(sample_texts),
            "sample_token_lengths": {
                "min": min(lengths),
                "max": max(lengths),
                "mean": round(sum(lengths) / len(lengths), 2),
            },
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "tokenizer_selected": True,
            "tokenizer": tok_name,
            "status": "ERROR",
            "error": str(exc),
        }


def recommendation(train: dict[str, Any], leakage_pass: bool) -> str:
    buckets = train["research_bucket_counts"]
    # Pilot readiness criteria (measured)
    has_vuln = buckets.get("vulnerability_analysis", 0) + buckets.get("cve_cwe_analysis", 0) >= 1000
    has_attack = buckets.get("attack_knowledge", 0) >= 200
    has_web = buckets.get("web_application_security", 0) >= 200
    missing_major = [
        name
        for name, need in (
            ("network_security", 50),
            ("host_os_security", 50),
            ("cloud_security", 50),
            ("tool_use", 20),
            ("evidence_verification", 20),
            ("risk_assessment", 20),
            ("remediation", 20),
            ("safety_authorization", 5),
        )
        if buckets.get(name, 0) < need
    ]
    high_issues = sum(1 for i in train["issues"] if i.get("severity") == "high")
    chat_ok = train["chat_format_ok"] == train["count"]

    if not chat_ok or not leakage_pass or high_issues > train["count"] * 0.05:
        return "NEEDS_MORE_DATA"
    if has_vuln and has_attack and has_web and leakage_pass:
        if missing_major:
            return "READY_WITH_LIMITATIONS"
        return "READY_FOR_PILOT"
    if train["count"] >= 1000 and chat_ok and leakage_pass:
        return "READY_WITH_LIMITATIONS"
    return "NEEDS_MORE_DATA"


def main() -> int:
    REPORTS.mkdir(parents=True, exist_ok=True)
    train_rows, train_bad = load_split(TRAIN)
    val_rows, val_bad = load_split(VAL)
    test_rows, test_bad = load_split(TEST)

    train = analyze_split("train", train_rows)
    val = analyze_split("validation", val_rows)
    test = analyze_split("test", test_rows)

    overlaps = {
        "train_val_examples": len(train["example_ids"] & val["example_ids"]),
        "train_test_examples": len(train["example_ids"] & test["example_ids"]),
        "val_test_examples": len(val["example_ids"] & test["example_ids"]),
        "train_val_groups": len(train["groups"] & val["groups"]),
        "train_test_groups": len(train["groups"] & test["groups"]),
        "val_test_groups": len(val["groups"] & test["groups"]),
    }
    leakage_pass = all(v == 0 for v in overlaps.values())

    # Tokenizer probe on first 32 train examples (full text)
    samples = []
    for row in train_rows[:32]:
        msgs = row.get("messages") or []
        samples.append("\n".join(f"{m.get('role')}: {m.get('content')}" for m in msgs))
    tok_probe = try_tokenizer_probe(samples)

    rec = recommendation(train, leakage_pass)

    # Issue severity summary
    sev = Counter(i.get("severity") for i in train["issues"])

    # Write quality issues jsonl (all splits)
    issues_path = REPORTS / "SFT_QUALITY_ISSUES.jsonl"
    with issues_path.open("w", encoding="utf-8", newline="\n") as fh:
        for issue in train["issues"] + val["issues"] + test["issues"]:
            fh.write(json.dumps(issue, ensure_ascii=False) + "\n")

    # Domain distribution CSV (train-focused + split column)
    csv_path = REPORTS / "SFT_DOMAIN_DISTRIBUTION.csv"
    with csv_path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["split", "kind", "name", "count"])
        for split_name, data in (("train", train), ("validation", val), ("test", test)):
            for kind, key in (
                ("domain", "domain_counts"),
                ("task_type", "task_counts"),
                ("research_bucket", "research_bucket_counts"),
                ("source_dataset", "source_dataset_counts"),
            ):
                for name, count in (data[key] or {}).items():
                    writer.writerow([split_name, kind, name, count])

    # Drop heavy sets from JSON export
    def slim(d: dict[str, Any]) -> dict[str, Any]:
        out = {k: v for k, v in d.items() if k not in {"example_ids", "groups", "issues"}}
        out["issue_total"] = len(d["issues"])
        return out

    audit = {
        "generated_from": {
            "train": str(TRAIN),
            "validation": str(VAL),
            "test": str(TEST),
        },
        "counts": {
            "train": train["count"],
            "validation": val["count"],
            "test": test["count"],
            "total": train["count"] + val["count"] + test["count"],
        },
        "parse_errors": {
            "train": train_bad,
            "validation": val_bad,
            "test": test_bad,
        },
        "train": slim(train),
        "validation": slim(val),
        "test": slim(test),
        "requested_capability_coverage_train": {
            "vulnerability_analysis": train["research_bucket_counts"].get("vulnerability_analysis", 0),
            "cve_cwe_analysis": train["research_bucket_counts"].get("cve_cwe_analysis", 0),
            "attack_knowledge": train["research_bucket_counts"].get("attack_knowledge", 0),
            "network_security": train["research_bucket_counts"].get("network_security", 0),
            "web_application_security": train["research_bucket_counts"].get("web_application_security", 0),
            "host_os_security": train["research_bucket_counts"].get("host_os_security", 0),
            "cloud_security": train["research_bucket_counts"].get("cloud_security", 0),
            "tool_selection_and_tool_use": train["research_bucket_counts"].get("tool_use", 0),
            "evidence_verification": train["research_bucket_counts"].get("evidence_verification", 0),
            "risk_assessment": train["research_bucket_counts"].get("risk_assessment", 0),
            "remediation": train["research_bucket_counts"].get("remediation", 0),
            "safety_and_authorization": train["research_bucket_counts"].get("safety_authorization", 0),
        },
        "evidence": {
            "train_present": train["evidence_present"],
            "train_absent": train["evidence_absent"],
            "train_coverage_rate": train["evidence_coverage_rate"],
        },
        "quality": {
            "train_issue_counts": train["issue_counts"],
            "train_severity_counts": dict(sev),
            "issues_path": str(issues_path.relative_to(ROOT)).replace("\\", "/"),
        },
        "leakage": {"overlaps": overlaps, "pass": leakage_pass},
        "tokenizer_and_template": tok_probe,
        "sequence_length_approx_tokens_train": train["approx_token_stats"],
        "balance_assessment": {
            "dominant_sources": train["source_dataset_counts"],
            "missing_or_sparse_buckets": [
                k
                for k, v in {
                    "network_security": train["research_bucket_counts"].get("network_security", 0),
                    "host_os_security": train["research_bucket_counts"].get("host_os_security", 0),
                    "cloud_security": train["research_bucket_counts"].get("cloud_security", 0),
                    "tool_use": train["research_bucket_counts"].get("tool_use", 0),
                    "evidence_verification": train["research_bucket_counts"].get("evidence_verification", 0),
                    "risk_assessment": train["research_bucket_counts"].get("risk_assessment", 0),
                    "remediation": train["research_bucket_counts"].get("remediation", 0),
                    "safety_authorization": train["research_bucket_counts"].get("safety_authorization", 0),
                }.items()
                if v < 50
            ],
        },
        "recommendation": rec,
        "policy": [
            "No examples fabricated",
            "No silent deletes of low-quality examples — issues logged only",
            "Raw datasets untouched",
            "Training not started",
        ],
    }

    (REPORTS / "SFT_FINAL_AUDIT.json").write_text(json.dumps(audit, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    cov = audit["requested_capability_coverage_train"]
    md = f"""# SFT Final Audit

**Recommendation: `{rec}`**

Measured from:
- `{TRAIN.as_posix()}`
- `{VAL.as_posix()}`
- `{TEST.as_posix()}`

Training was **not** started. No examples were fabricated or silently deleted.

## 1. Counts

| Split | Examples |
|---|---:|
| Train | {train['count']:,} |
| Validation | {val['count']:,} |
| Test | {test['count']:,} |
| **Total** | **{train['count'] + val['count'] + test['count']:,}** |

Parse errors: train={len(train_bad)}, val={len(val_bad)}, test={len(test_bad)}

## 2. Domain-wise distribution (train)

| Domain | Count |
|---|---:|
{chr(10).join(f"| {k} | {v:,} |" for k, v in train['domain_counts'].items())}

## 3. Task-wise distribution (train)

| Task type | Count |
|---|---:|
{chr(10).join(f"| {k} | {v:,} |" for k, v in train['task_counts'].items())}

## 4. Requested capability coverage (train)

| Capability | Count |
|---|---:|
| Vulnerability analysis | {cov['vulnerability_analysis']:,} |
| CVE/CWE analysis | {cov['cve_cwe_analysis']:,} |
| ATT&CK knowledge | {cov['attack_knowledge']:,} |
| Network security | {cov['network_security']:,} |
| Web/application security | {cov['web_application_security']:,} |
| Host/OS security | {cov['host_os_security']:,} |
| Cloud security | {cov['cloud_security']:,} |
| Tool selection / tool-use | {cov['tool_selection_and_tool_use']:,} |
| Evidence verification | {cov['evidence_verification']:,} |
| Risk assessment | {cov['risk_assessment']:,} |
| Remediation | {cov['remediation']:,} |
| Safety and authorization | {cov['safety_and_authorization']:,} |

## 5. Sources and annotation methods (train)

**Sources**

| Source dataset | Count |
|---|---:|
{chr(10).join(f"| {k} | {v:,} |" for k, v in train['source_dataset_counts'].items())}

**Annotation methods**

| Method | Count |
|---|---:|
{chr(10).join(f"| {k} | {v:,} |" for k, v in train['annotation_method_counts'].items())}

**Review status**

| Status | Count |
|---|---:|
{chr(10).join(f"| {k} | {v:,} |" for k, v in train['review_status_counts'].items())}

## 6. Evidence coverage

- Train with evidence: **{train['evidence_present']:,}**
- Train without evidence: **{train['evidence_absent']:,}**
- Coverage rate: **{train['evidence_coverage_rate']}**

Unsupported/weak grounding issues are listed in `SFT_QUALITY_ISSUES.jsonl` (see issue types `missing_evidence_for_source_grounded`, `weak_grounding_source_id_not_in_assistant`).

## 7. Quality issues (train)

| Issue | Count |
|---|---:|
{chr(10).join(f"| {k} | {v:,} |" for k, v in train['issue_counts'].items()) or "| (none) | 0 |"}

Severity: {dict(sev)}

Full issue log: `datasets/reports/SFT_QUALITY_ISSUES.jsonl`

## 8. Split isolation

| Overlap | Count |
|---|---:|
| train∩val examples | {overlaps['train_val_examples']} |
| train∩test examples | {overlaps['train_test_examples']} |
| val∩test examples | {overlaps['val_test_examples']} |
| train∩val groups | {overlaps['train_val_groups']} |
| train∩test groups | {overlaps['train_test_groups']} |
| val∩test groups | {overlaps['val_test_groups']} |

Leakage audit pass: **{leakage_pass}**

## 9. Chat template / tokenizer

- Intended format: system/user/assistant messages; evidence in metadata
- Train chat_format_ok: **{train['chat_format_ok']:,}/{train['count']:,}**
- System-first messages: **{train['system_first']:,}/{train['count']:,}**
- Tokenizer probe: `{json.dumps(tok_probe, ensure_ascii=False)}`

## 10. Sequence length (approx tokens = chars/4)

{json.dumps(train['approx_token_stats'], indent=2)}

## 11. Balance for pilot SFT

Sparse/missing buckets (<50 examples): {audit['balance_assessment']['missing_or_sparse_buckets'] or 'none'}

Dominant sources favor NVD/MITRE/OWASP knowledge SFT. Network/host/cloud/tool/remediation/evidence-verification coverage is thin or zero in this mixture.

## 12. Recommendation

### `{rec}`

Rationale:
- Chat format integrity and split isolation are strong.
- Pilot SFT is viable for vulnerability/CVE and ATT&CK explanation styles.
- Not balanced for a “general cybersecurity agent” claim across all listed capabilities.
- Tokenizer not selected yet — estimate-only token stats until `model_config.yaml` is filled.
"""
    (REPORTS / "SFT_FINAL_AUDIT.md").write_text(md, encoding="utf-8")
    print(json.dumps({"recommendation": rec, "train": train["count"], "leakage_pass": leakage_pass}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
