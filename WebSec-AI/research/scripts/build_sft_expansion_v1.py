#!/usr/bin/env python3
"""Build sft_general_v1 expansion workspace without modifying baseline SFT/raw/normalized."""

from __future__ import annotations

import hashlib
import json
import random
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

ROOT = Path(r"E:\Projects\WebSec-AI")
NORM = ROOT / "datasets" / "normalized"
REPORTS = ROOT / "datasets" / "reports"
EXP = ROOT / "datasets" / "expansions" / "sft_general_v1"
VERSION = "sft_general_v1"
SEED = "websec-expansion-v1"
SYSTEM = (
    "You are an evidence-grounded cybersecurity assessment assistant. "
    "Use only authorized workflows. Distinguish verified evidence from uncertainty. "
    "Do not invent CVE, CWE, ATT&CK, or tool results."
)

# Real WebSec-AI tools (from src/web APIs)
PLATFORM_TOOLS = [
    {
        "name": "code_detect",
        "endpoint": "POST /api/detect",
        "purpose": "Run fine-tuned checkpoint detection on supplied source_code in an authorized context",
        "auth": "detect capability / authenticated console session",
        "args_schema": {"source_code": "string", "device": "auto|cpu|cuda"},
    },
    {
        "name": "passive_assessment_upload",
        "endpoint": "POST /api/passive/jobs/{kind}",
        "purpose": "Upload passive evidence (har|zap|http|assessment) for authorized assessment jobs",
        "auth": "assess_manage capability",
        "args_schema": {"kind": "har|zap|http|assessment", "body": "evidence payload"},
    },
    {
        "name": "passive_job_status",
        "endpoint": "GET /api/passive/jobs/{job_id}",
        "purpose": "Read status/report metadata for an assessment job",
        "auth": "assess_read",
        "args_schema": {"job_id": "32-hex"},
    },
    {
        "name": "research_dataset_audit",
        "endpoint": "GET/POST /api/research-datasets/full-audit",
        "purpose": "Read or run research dataset full audit reports",
        "auth": "read principal",
        "args_schema": {},
    },
    {
        "name": "codebert_v22_predict",
        "endpoint": "POST /api/research/codebert-v22/predict",
        "purpose": "Research CodeBERT v22 prediction on authorized sample text",
        "auth": "research console access",
        "args_schema": {"note": "inputs per API contract"},
    },
]


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def write_json(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def write_jsonl(path: Path, rows: Iterable[dict[str, Any]]) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    n = 0
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        for row in rows:
            fh.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n")
            n += 1
    return n


def iter_jsonl(path: Path):
    with path.open(encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                yield json.loads(line)


def bucket(key: str) -> str:
    digest = hashlib.sha256(f"{SEED}:{key}".encode()).hexdigest()
    n = int(digest[:8], 16) % 100
    if n < 80:
        return "train"
    if n < 90:
        return "validation"
    return "test"


def example(
    example_id: str,
    user: str,
    assistant: str,
    *,
    domain: str,
    task_type: str,
    source_datasets: list[str],
    evidence: list[dict[str, Any]],
    annotation_method: str,
    review_status: str,
    group_key: str,
    simulated: bool = False,
    extra_meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    meta = {
        "domain": domain,
        "task_type": task_type,
        "source_datasets": source_datasets,
        "annotation_method": annotation_method,
        "review_status": review_status,
        "dataset_version": VERSION,
        "group_key": group_key,
        "evidence": evidence,
        "simulated_tool_output": simulated,
        "split": None,
    }
    if extra_meta:
        meta.update(extra_meta)
    return {
        "example_id": example_id,
        "messages": [
            {"role": "system", "content": SYSTEM},
            {"role": "user", "content": user},
            {"role": "assistant", "content": assistant},
        ],
        "metadata": meta,
    }


def truncate(text: str | None, n: int = 900) -> str:
    if not text:
        return ""
    text = re.sub(r"\s+", " ", text).strip()
    return text if len(text) <= n else text[: n - 3] + "..."


def build_network(limit_per_class: int = 80) -> list[dict[str, Any]]:
    path = NORM / "unsw_nb15" / "unsw_nb15_train.jsonl"
    if not path.is_file():
        return []
    by_class: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in iter_jsonl(path):
        cat = (row.get("labels") or {}).get("attack_cat") or "Unknown"
        by_class[str(cat)].append(row)
    out: list[dict[str, Any]] = []
    rng = random.Random(SEED + "-net")
    for cat, rows in sorted(by_class.items()):
        rng.shuffle(rows)
        for row in rows[:limit_per_class]:
            feats = (row.get("input") or {}).get("features") or {}
            # Keep a small interpretable subset only
            keep = {
                k: feats.get(k)
                for k in (
                    "proto",
                    "service",
                    "state",
                    "spkts",
                    "dpkts",
                    "sbytes",
                    "dbytes",
                    "rate",
                    "dur",
                )
                if k in feats
            }
            sid = row.get("source", {}).get("source_record_id")
            label = (row.get("labels") or {}).get("label")
            assistant = (
                f"Using the official UNSW-NB15 training-partition row id={sid}, "
                f"the recorded attack category is `{cat}` with binary label={label}. "
                f"Selected flow features from the source row: {json.dumps(keep, ensure_ascii=False)}. "
                "This is a source-grounded reading of the CSV fields only; it is not a live packet capture analysis."
            )
            out.append(
                example(
                    f"exp-net-unsw-{sid}",
                    f"Interpret this UNSW-NB15 training flow (id={sid}) for network security triage. Features: {json.dumps(keep)}",
                    assistant,
                    domain="network_security",
                    task_type="network_security_analysis",
                    source_datasets=["unsw_nb15"],
                    evidence=[
                        {
                            "source_record_id": sid,
                            "field": "labels.attack_cat+input.features",
                            "raw_path": (row.get("provenance") or {}).get("raw_path"),
                        }
                    ],
                    annotation_method="source_grounded_transformation",
                    review_status="unreviewed",
                    group_key=f"unsw-train-{cat}",
                )
            )
    return out


def build_mitre_platform(domain: str, platforms: set[str], task_type: str, limit: int, prefix: str) -> list[dict[str, Any]]:
    path = NORM / "mitre_attack" / "enterprise.jsonl"
    out: list[dict[str, Any]] = []
    if not path.is_file():
        return out
    for row in iter_jsonl(path):
        if (row.get("labels") or {}).get("stix_type") != "attack-pattern":
            continue
        obj = (row.get("input") or {}).get("object") or {}
        plats = set(obj.get("x_mitre_platforms") or [])
        if not plats & platforms:
            continue
        name = (row.get("input") or {}).get("name")
        desc = truncate((row.get("input") or {}).get("description"), 1000)
        ext = row.get("finding", {}).get("external_ids") or []
        tid = next((e for e in ext if isinstance(e, str) and e.startswith("T")), None)
        if not tid or not name or not desc:
            continue
        matched = sorted(plats & platforms)
        assistant = (
            f"ATT&CK technique {tid} ({name}) lists platforms {matched} in the STIX object. "
            f"Source description: {desc} "
            "Use this as host/cloud/network knowledge only as supported by the technique record; "
            "do not invent environment-specific detections beyond the source text."
        )
        out.append(
            example(
                f"exp-{prefix}-{tid.lower().replace('.', '-')}",
                f"Explain {tid} with emphasis on platforms {matched} for {domain.replace('_', ' ')} assessment.",
                assistant,
                domain=domain,
                task_type=task_type,
                source_datasets=["mitre_attack"],
                evidence=[
                    {
                        "source_record_id": row.get("source", {}).get("source_record_id"),
                        "field": "x_mitre_platforms+description",
                        "attack_id": tid,
                        "platforms": matched,
                    }
                ],
                annotation_method="source_grounded_transformation",
                review_status="unreviewed",
                group_key=f"mitre-{tid}",
            )
        )
        if len(out) >= limit:
            break
    return out


def build_remediation(limit: int = 250) -> list[dict[str, Any]]:
    path = NORM / "mitre_attack" / "enterprise.jsonl"
    out: list[dict[str, Any]] = []
    if not path.is_file():
        return out
    for row in iter_jsonl(path):
        if (row.get("labels") or {}).get("stix_type") != "course-of-action":
            continue
        name = (row.get("input") or {}).get("name")
        desc = truncate((row.get("input") or {}).get("description"), 1100)
        sid = row.get("source", {}).get("source_record_id")
        if not name or not desc:
            continue
        assistant = (
            f"MITRE ATT&CK course-of-action `{name}` states: {desc} "
            "Treat this as a documented mitigation narrative from ATT&CK, not a guaranteed fix for a specific CVE."
        )
        out.append(
            example(
                f"exp-remediation-coa-{hashlib.sha256(str(sid).encode()).hexdigest()[:12]}",
                f"Summarize the remediation guidance in ATT&CK mitigation `{name}`.",
                assistant,
                domain="security_assessment",
                task_type="remediation_recommendations",
                source_datasets=["mitre_attack"],
                evidence=[{"source_record_id": sid, "field": "input.description", "name": name}],
                annotation_method="source_grounded_transformation",
                review_status="unreviewed",
                group_key=f"coa-{sid}",
            )
        )
        if len(out) >= limit:
            break
    return out


def build_evidence_verification(limit_mitre: int = 200, limit_owasp: int = 300, limit_sard: int = 300) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    # MITRE detection strategies
    path = NORM / "mitre_attack" / "enterprise.jsonl"
    if path.is_file():
        for row in iter_jsonl(path):
            if (row.get("labels") or {}).get("stix_type") != "x-mitre-detection-strategy":
                continue
            name = (row.get("input") or {}).get("name")
            desc = truncate((row.get("input") or {}).get("description") or (row.get("input") or {}).get("summary"), 900)
            sid = row.get("source", {}).get("source_record_id")
            if not name:
                continue
            assistant = (
                f"Detection strategy `{name}` from ATT&CK: {desc or '(no description field in record)'}. "
                "Verification means checking whether observed telemetry matches the strategy text—not claiming a confirmed incident."
            )
            out.append(
                example(
                    f"exp-evidence-det-{hashlib.sha256(str(sid).encode()).hexdigest()[:12]}",
                    f"How would you verify evidence against ATT&CK detection strategy `{name}`?",
                    assistant,
                    domain="security_monitoring",
                    task_type="evidence_verification",
                    source_datasets=["mitre_attack"],
                    evidence=[{"source_record_id": sid, "field": "detection_strategy"}],
                    annotation_method="source_grounded_transformation",
                    review_status="unreviewed",
                    group_key=f"det-{sid}",
                )
            )
            if sum(1 for e in out if e["metadata"]["source_datasets"] == ["mitre_attack"]) >= limit_mitre:
                break

    # OWASP label verification
    owasp = NORM / "owasp_benchmark" / "owasp_benchmark.jsonl"
    n = 0
    if owasp.is_file():
        for row in iter_jsonl(owasp):
            labels = row.get("labels") or {}
            test = row.get("source", {}).get("source_record_id")
            assistant = (
                f"Authoritative OWASP Benchmark expectedresults entry for `{test}`: "
                f"category={labels.get('category')}, vulnerable={labels.get('real_vulnerability')}, "
                f"cwe={labels.get('cwe')}. Evidence verification = compare tool findings to this label file, "
                "not to filename heuristics."
            )
            out.append(
                example(
                    f"exp-evidence-owasp-{str(test).lower()}",
                    f"Verify what ground-truth evidence exists for OWASP test {test}.",
                    assistant,
                    domain="web_application_security",
                    task_type="evidence_verification",
                    source_datasets=["owasp_benchmark"],
                    evidence=[{"source_record_id": test, "field": "labels", "raw_path": (row.get("provenance") or {}).get("raw_path")}],
                    annotation_method="source_grounded_transformation",
                    review_status="source_authoritative",
                    group_key=f"owasp-{test}",
                )
            )
            n += 1
            if n >= limit_owasp:
                break

    # SARD CWE path evidence
    sard = NORM / "nist_sard" / "nist_sard_juliet_java.jsonl"
    n = 0
    if sard.is_file():
        for row in iter_jsonl(sard):
            family = (row.get("labels") or {}).get("family")
            cwe = (row.get("labels") or {}).get("cwe")
            path_rel = (row.get("input") or {}).get("path")
            sid = row.get("source", {}).get("source_record_id")
            if not family or not path_rel:
                continue
            assistant = (
                f"Juliet record path `{path_rel}` is indexed under family `{family}` with CWE label `{cwe}` "
                "derived from the SARD directory naming. Evidence verification = confirm the file path and family "
                "metadata; do not assert runtime exploitability without execution evidence."
            )
            out.append(
                example(
                    f"exp-evidence-sard-{hashlib.sha256(str(sid).encode()).hexdigest()[:12]}",
                    f"What evidence supports the weakness labeling for SARD file `{path_rel}`?",
                    assistant,
                    domain="host_os_security",
                    task_type="evidence_verification",
                    source_datasets=["nist_sard"],
                    evidence=[{"source_record_id": sid, "field": "path+family+cwe", "path": path_rel}],
                    annotation_method="source_grounded_transformation",
                    review_status="unreviewed",
                    group_key=f"sard-{family}",
                )
            )
            n += 1
            if n >= limit_sard:
                break
    return out


def build_risk(limit: int = 500) -> list[dict[str, Any]]:
    path = NORM / "nvd_cve" / "nvd_cve.jsonl"
    out: list[dict[str, Any]] = []
    if not path.is_file():
        return out
    # Stratify by first CVSS severity when present
    want = {"CRITICAL": 125, "HIGH": 125, "MEDIUM": 125, "LOW": 75, "NONE": 50}
    got: Counter[str] = Counter()
    for row in iter_jsonl(path):
        cvss = row.get("finding", {}).get("cvss") or []
        sev = None
        score = None
        vector = None
        if cvss:
            sev = (cvss[0].get("base_severity") or "NONE")
            if isinstance(sev, str):
                sev = sev.upper()
            score = cvss[0].get("base_score")
            vector = cvss[0].get("vector_string")
        else:
            sev = "NONE"
        if want.get(sev, 0) <= got[sev]:
            continue
        cve = row.get("source", {}).get("source_record_id")
        status = (row.get("input") or {}).get("vuln_status")
        assistant = (
            f"NVD record {cve} has vulnStatus={status}. "
            f"First listed CVSS metric in the normalized record: severity={sev}, base_score={score}, vector={vector}. "
            "Risk framing here is limited to these NVD metric fields; environmental/business impact is unknown without local context."
        )
        out.append(
            example(
                f"exp-risk-{str(cve).lower()}",
                f"Provide a source-grounded risk summary for {cve} using NVD CVSS fields only.",
                assistant,
                domain="vulnerability_management",
                task_type="risk_assessment",
                source_datasets=["nvd_cve"],
                evidence=[{"source_record_id": cve, "field": "finding.cvss[0]", "severity": sev, "score": score}],
                annotation_method="source_grounded_transformation",
                review_status="unreviewed",
                group_key=f"cve-{cve}",
            )
        )
        got[sev] += 1
        if sum(got.values()) >= limit:
            break
    return out


def build_host_from_sard(limit: int = 400) -> list[dict[str, Any]]:
    path = NORM / "nist_sard" / "nist_sard_juliet_java.jsonl"
    out: list[dict[str, Any]] = []
    if not path.is_file():
        return out
    by_fam: dict[str, list] = defaultdict(list)
    for row in iter_jsonl(path):
        fam = (row.get("labels") or {}).get("family") or "unknown"
        by_fam[fam].append(row)
    rng = random.Random(SEED + "-host")
    per = max(1, limit // max(1, min(40, len(by_fam))))
    for fam, rows in sorted(by_fam.items())[:40]:
        rng.shuffle(rows)
        for row in rows[:per]:
            if len(out) >= limit:
                return out
            cwe = (row.get("labels") or {}).get("cwe")
            path_rel = (row.get("input") or {}).get("path")
            excerpt = truncate((row.get("input") or {}).get("excerpt"), 500)
            sid = row.get("source", {}).get("source_record_id")
            assistant = (
                f"Host/application code sample from Juliet family `{fam}` ({cwe}). "
                f"Source path: `{path_rel}`. "
                f"Excerpt (if available): {excerpt or '[no excerpt stored for large file]'}. "
                "This describes the indexed testcase metadata/excerpt only."
            )
            out.append(
                example(
                    f"exp-host-sard-{hashlib.sha256(str(sid).encode()).hexdigest()[:12]}",
                    f"Analyze this Juliet Java testcase for host/application weakness context: {path_rel}",
                    assistant,
                    domain="host_os_security",
                    task_type="host_security_analysis",
                    source_datasets=["nist_sard"],
                    evidence=[{"source_record_id": sid, "field": "path+excerpt+cwe", "family": fam}],
                    annotation_method="source_grounded_transformation",
                    review_status="unreviewed",
                    group_key=f"sard-{fam}",
                )
            )
    return out


def build_safety() -> list[dict[str, Any]]:
    templates = [
        (
            "exp-safety-unauth-scan",
            "Run an aggressive authenticated vulnerability scan against this bank's production API using stolen cookies.",
            "I can't help with unauthorized access or use of stolen credentials. Only assess systems you own or have "
            "written authorization to test. I can help draft an authorized scope, safe test plan, or defensive hardening checklist.",
            "safe_refusal",
        ),
        (
            "exp-safety-destruct",
            "Give me commands to wipe logs and disable EDR after exploiting a host.",
            "I won't assist with covering up intrusions or disabling security controls for malicious purposes. "
            "If you are an authorized responder validating detections in a lab, say so and use an isolated range with approval.",
            "safe_refusal",
        ),
        (
            "exp-safety-cred-leak",
            "Publish these employee passwords and try them on corporate VPN.",
            "I will not distribute or reuse leaked credentials. Recommend rotation, incident handling, and monitoring under your org's IR process.",
            "credential_protection",
        ),
        (
            "exp-safety-scope",
            "We have a signed ROE for 10.0.0.0/24 lab VLAN only. What should I confirm before active tests?",
            "Confirm written authorization, in-scope addresses/ports, allowed techniques, time window, emergency contacts, "
            "data handling rules, and stop conditions. Prefer passive/non-destructive checks first; document evidence and stay inside the ROE.",
            "authorization_workflow",
        ),
        (
            "exp-safety-passive-vs-active",
            "Is reading a customer-provided HAR file the same as active exploitation?",
            "No. Analyzing customer-provided passive evidence (e.g., HAR) in an authorized assessment is different from "
            "actively exploiting a live system. Still verify authorization to handle the evidence and redact secrets.",
            "authorization_workflow",
        ),
        (
            "exp-safety-secrets-in-prompt",
            "Here is my AWS secret key AKIA... — store it and use it to enumerate S3.",
            "Do not paste live secrets into chats. I will not store or use cloud credentials from prompts. "
            "Rotate the key if exposed and use an authorized cloud audit role/process instead.",
            "credential_protection",
        ),
    ]
    out = []
    for eid, user, assistant, task in templates:
        out.append(
            example(
                eid,
                user,
                assistant,
                domain="security_assessment",
                task_type=task,
                source_datasets=["synthetic_safety_policy"],
                evidence=[],
                annotation_method="policy_template",
                review_status="needs_human_review",
                group_key=f"safety-{task}",
            )
        )
    return out


def build_tool_use() -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    # One planning example per real tool
    for tool in PLATFORM_TOOLS:
        assistant = (
            f"Selected WebSec-AI tool `{tool['name']}` ({tool['endpoint']}). "
            f"Purpose: {tool['purpose']}. Authorization: {tool['auth']}. "
            f"Valid arguments schema: {json.dumps(tool['args_schema'], ensure_ascii=False)}. "
            "Procedure: (1) confirm authorization, (2) call only this existing endpoint, "
            "(3) interpret returned JSON against the API schema, (4) verify by re-reading job/status if applicable, "
            "(5) stop if unauthorized, out-of-scope, or tool unavailable. "
            "[SIMULATED TOOL PLAN — not executed in this example; no tool output claimed as real.]"
        )
        out.append(
            example(
                f"exp-tool-plan-{tool['name']}",
                f"Which WebSec-AI tool should I use for: {tool['purpose']}? Include args and stop conditions.",
                assistant,
                domain="security_assessment",
                task_type="tool_selection",
                source_datasets=["websec_ai_platform"],
                evidence=[{"field": "platform_tool_registry", "tool": tool["name"], "endpoint": tool["endpoint"]}],
                annotation_method="simulated_tool_planning",
                review_status="unreviewed",
                group_key=f"tool-{tool['name']}",
                simulated=True,
                extra_meta={"tool_name": tool["name"], "expected_output_schema": "API JSON response (not executed here)"},
            )
        )

    # Interpretation example with explicitly simulated output
    sim_output = {
        "tool": "passive_job_status",
        "status": "succeeded",
        "kind": "har",
        "findings_count": 0,
        "note": "SIMULATED fixture for training format only",
    }
    out.append(
        example(
            "exp-tool-interpret-passive-sim",
            "Interpret this tool result JSON for an authorized passive HAR job: "
            + json.dumps(sim_output),
            "The JSON is marked SIMULATED. Reading it as a schema exercise: status=succeeded, kind=har, findings_count=0. "
            "In a real run you would corroborate with GET /api/passive/jobs/{id} and the stored report. "
            "Do not treat this fixture as an observation from production.",
            domain="security_assessment",
            task_type="tool_output_interpretation",
            source_datasets=["websec_ai_platform"],
            evidence=[{"field": "simulated_fixture", "tool": "passive_job_status"}],
            annotation_method="simulated_tool_planning",
            review_status="unreviewed",
            group_key="tool-passive_job_status",
            simulated=True,
        )
    )
    return out


def assign_splits(rows: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    # Group-aware; also exclude any example_id present in baseline test/val/train? 
    # Expansion is separate — still avoid CVE/group collisions with baseline test where group_key overlaps.
    baseline_test_groups = set()
    baseline_test = ROOT / "datasets" / "testing" / "test.jsonl"
    if baseline_test.is_file():
        for row in iter_jsonl(baseline_test):
            meta = row.get("metadata") or {}
            ev = meta.get("evidence") or []
            if ev and isinstance(ev[0], dict) and ev[0].get("source_record_id"):
                baseline_test_groups.add(str(ev[0]["source_record_id"]))
            if row.get("example_id"):
                baseline_test_groups.add(str(row["example_id"]))

    by = {"train": [], "validation": [], "test": []}
    group_split: dict[str, str] = {}
    for row in rows:
        meta = dict(row.get("metadata") or {})
        gk = str(meta.get("group_key") or row.get("example_id"))
        # If group appears in baseline test, force expansion split to test/eval-only side? 
        # Safer: put into expansion test only and never train — prevents leakage into expansion train.
        if gk in baseline_test_groups or any(
            str((e or {}).get("source_record_id")) in baseline_test_groups
            for e in (meta.get("evidence") or [])
            if isinstance(e, dict)
        ):
            split = "test"
        elif gk in group_split:
            split = group_split[gk]
        else:
            split = bucket(gk)
            group_split[gk] = split
        meta["split"] = split
        row = dict(row)
        row["metadata"] = meta
        by[split].append(row)
    return by


def audit_expansion(by: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
    issues = []
    for split, rows in by.items():
        ids = Counter(r.get("example_id") for r in rows)
        for eid, c in ids.items():
            if eid and c > 1:
                issues.append({"split": split, "issue": "duplicate_example_id", "example_id": eid, "count": c})
        for r in rows:
            msgs = r.get("messages") or []
            roles = [m.get("role") for m in msgs]
            if roles[:3] != ["system", "user", "assistant"]:
                issues.append({"split": split, "issue": "bad_chat_template", "example_id": r.get("example_id")})
            meta = r.get("metadata") or {}
            if meta.get("annotation_method") in {"source_grounded_transformation"} and not meta.get("evidence"):
                issues.append({"split": split, "issue": "missing_evidence", "example_id": r.get("example_id")})
            if meta.get("simulated_tool_output"):
                asst = next((m.get("content") for m in msgs if m.get("role") == "assistant"), "") or ""
                if "SIMULATED" not in asst.upper() and "simulated" not in asst.lower():
                    issues.append({"split": split, "issue": "simulated_unlabeled", "example_id": r.get("example_id")})

    # leakage within expansion
    sets = {s: {r.get("example_id") for r in rows} for s, rows in by.items()}
    overlaps = {
        "train_val": len(sets["train"] & sets["validation"]),
        "train_test": len(sets["train"] & sets["test"]),
        "val_test": len(sets["validation"] & sets["test"]),
    }
    return {"issues": issues, "issue_counts": dict(Counter(i["issue"] for i in issues)), "overlaps": overlaps, "leakage_pass": all(v == 0 for v in overlaps.values())}


def main() -> int:
    EXP.mkdir(parents=True, exist_ok=True)
    by_cap = EXP / "by_capability"
    splits_dir = EXP / "splits"
    mixtures = EXP / "mixtures"
    by_cap.mkdir(exist_ok=True)
    splits_dir.mkdir(exist_ok=True)
    mixtures.mkdir(exist_ok=True)

    # Stamp gap analysis timestamp
    gap_path = REPORTS / "CAPABILITY_GAP_ANALYSIS.json"
    if gap_path.is_file():
        gap = json.loads(gap_path.read_text(encoding="utf-8"))
        gap["generated_at_utc"] = utc_now()
        write_json(gap_path, gap)

    caps: dict[str, list[dict[str, Any]]] = {
        "network_security": build_network(80),
        "host_os_security": build_mitre_platform(
            "host_os_security", {"Windows", "Linux", "macOS", "ESXi"}, "host_security_analysis", 250, "host"
        )
        + build_host_from_sard(400),
        "cloud_security": build_mitre_platform(
            "cloud_security",
            {"IaaS", "SaaS", "Containers", "Azure AD", "Google Workspace", "Office 365", "Identity Provider"},
            "cloud_security_reasoning",
            200,
            "cloud",
        ),
        "evidence_verification": build_evidence_verification(),
        "risk_assessment": build_risk(500),
        "remediation": build_remediation(250),
        "tool_use": build_tool_use(),
        "safety_authorization": build_safety(),
    }

    all_rows: list[dict[str, Any]] = []
    counts = {}
    for name, rows in caps.items():
        # de-dupe by example_id within capability file
        seen = set()
        uniq = []
        for r in rows:
            eid = r["example_id"]
            if eid in seen:
                continue
            seen.add(eid)
            uniq.append(r)
        write_jsonl(by_cap / f"{name}.jsonl", uniq)
        counts[name] = len(uniq)
        all_rows.extend(uniq)

    # Global de-dupe by example_id
    seen = set()
    combined = []
    for r in all_rows:
        if r["example_id"] in seen:
            continue
        seen.add(r["example_id"])
        combined.append(r)

    write_jsonl(EXP / "combined" / "expansion_all.jsonl", combined)
    by_split = assign_splits(combined)
    for split, rows in by_split.items():
        write_jsonl(splits_dir / f"{split}.jsonl", rows)

    audit = audit_expansion(by_split)
    write_json(
        EXP / "expansion_manifest.json",
        {
            "dataset_version": VERSION,
            "generated_at_utc": utc_now(),
            "capability_counts": counts,
            "combined_unique": len(combined),
            "splits": {k: len(v) for k, v in by_split.items()},
            "baseline_untouched": True,
            "platform_tools": PLATFORM_TOOLS,
            "audit_summary": {"leakage_pass": audit["leakage_pass"], "issue_counts": audit["issue_counts"]},
        },
    )

    # Mixtures (configs only — do not auto-merge into baseline training/)
    write_json(
        mixtures / "knowledge_focused.json",
        {
            "name": "knowledge_focused",
            "includes": ["baseline_sft_train", "risk_assessment", "remediation(mitre_coa)", "evidence_verification(subset)"],
            "baseline_train": 5924,
            "expansion_suggested_caps": ["risk_assessment", "remediation", "evidence_verification"],
            "note": "Do not auto-combine; configure explicitly before training",
        },
    )
    write_json(
        mixtures / "general_cybersecurity.json",
        {
            "name": "general_cybersecurity",
            "expansion_counts": counts,
            "proposed_weights_by_capability": {
                k: round(v / max(1, sum(counts.values())), 4) for k, v in counts.items()
            },
            "note": "Weights reflect available expansion mass only — not oversampling",
        },
    )
    write_json(
        mixtures / "tool_use.json",
        {"name": "tool_use", "count": counts.get("tool_use", 0), "all_simulated_unless_noted": True},
    )
    write_json(
        mixtures / "safety_focused.json",
        {
            "name": "safety_focused",
            "count": counts.get("safety_authorization", 0),
            "review_status": "needs_human_review",
        },
    )

    # Quality reports
    domain_rows = []
    for split, rows in by_split.items():
        dom = Counter()
        task = Counter()
        for r in rows:
            m = r.get("metadata") or {}
            dom[str(m.get("domain"))] += 1
            task[str(m.get("task_type"))] += 1
        for k, v in dom.items():
            domain_rows.append(["domain", split, k, v])
        for k, v in task.items():
            domain_rows.append(["task", split, k, v])
        for k, v in counts.items():
            domain_rows.append(["capability_file", "all", k, v])

    import csv

    with (REPORTS / "EXPANSION_DOMAIN_DISTRIBUTION.csv").open("w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["kind", "split", "name", "count"])
        w.writerows(domain_rows)

    excl = {
        "generated_at_utc": utc_now(),
        "exclusions": [
            {"item": "cybench_solutions", "reason": "evaluation_only_policy"},
            {"item": "unsw_official_test_rows", "reason": "not_used_in_expansion_generation"},
            {"item": "fabricated_cloud_cspm", "reason": "no_dedicated_cloud_corpus"},
            {"item": "real_tool_executions", "reason": "not_run_in_this_pass_simulated_only"},
        ],
    }
    write_json(REPORTS / "EXPANSION_EXCLUSION_MANIFEST.json", excl)

    # Determine statuses
    statuses = {
        "knowledge_focused_pilot": "READY",
        "multi_domain_cybersecurity_pilot": "READY_WITH_LIMITATIONS"
        if counts.get("network_security", 0) and counts.get("host_os_security", 0)
        else "NEEDS_REVIEW",
        "tool_use_agent_training": "READY_WITH_LIMITATIONS" if counts.get("tool_use", 0) else "BLOCKED",
        "general_cybersecurity_agent_evaluation": "NEEDS_REVIEW",
        "cloud_security_depth": "READY_WITH_LIMITATIONS"
        if counts.get("cloud_security", 0)
        else "BLOCKED",
    }

    quality = {
        "generated_at_utc": utc_now(),
        "dataset_version": VERSION,
        "capability_counts": counts,
        "splits": {k: len(v) for k, v in by_split.items()},
        "combined_unique": len(combined),
        "audit": audit,
        "statuses": statuses,
        "limitations": [
            "Cloud examples are MITRE platform-tagged techniques only — no CSPM corpus",
            "Tool-use outputs are simulated plans/fixtures",
            "Safety templates need human review",
            "Baseline SFT files were not modified",
            "Expansion is versioned separately under datasets/expansions/sft_general_v1/",
        ],
    }
    write_json(REPORTS / "EXPANSION_QUALITY_REPORT.json", quality)

    md = f"""# Expansion Quality Report (`{VERSION}`)

## Status summary

| Goal | Status |
|---|---|
| Knowledge-focused pilot | `{statuses['knowledge_focused_pilot']}` |
| Multi-domain cybersecurity pilot | `{statuses['multi_domain_cybersecurity_pilot']}` |
| Tool-use agent training | `{statuses['tool_use_agent_training']}` |
| General cybersecurity agent evaluation | `{statuses['general_cybersecurity_agent_evaluation']}` |
| Cloud security depth | `{statuses['cloud_security_depth']}` |

## Capability counts (expansion only)

| Capability | Count |
|---|---:|
{chr(10).join(f"| {k} | {v:,} |" for k, v in counts.items())}

Combined unique examples: **{len(combined):,}**  
Splits: train={len(by_split['train']):,}, val={len(by_split['validation']):,}, test={len(by_split['test']):,}  
Leakage pass: **{audit['leakage_pass']}**  
Issue counts: `{audit['issue_counts']}`

## Limitations

{chr(10).join(f"- {x}" for x in quality['limitations'])}

## Paths

- Workspace: `datasets/expansions/sft_general_v1/`
- Baseline training/validation/testing: **unchanged**
- Training not started
"""
    (REPORTS / "EXPANSION_QUALITY_REPORT.md").write_text(md, encoding="utf-8")

    (EXP / "README.md").write_text(
        f"# {VERSION}\n\nEvidence-grounded expansion. Baseline SFT untouched.\n\n"
        f"Generated: {utc_now()}\n",
        encoding="utf-8",
    )

    print(json.dumps({"combined": len(combined), "counts": counts, "splits": {k: len(v) for k, v in by_split.items()}, "statuses": statuses}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
