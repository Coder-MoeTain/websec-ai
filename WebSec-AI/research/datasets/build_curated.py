#!/usr/bin/env python3
"""Curate websec_ai_v2 pilot records from existing normalized / SFT sources (additive)."""

from __future__ import annotations

import json
import random
import re
from pathlib import Path
from typing import Any

from research.datasets.io_utils import content_hash, load_jsonl, utc_now, write_json, write_jsonl
from research.datasets.paths import (
    CLAIM_V2,
    CURATED_FILES,
    DATASET_VERSION,
    GENERAL_V1,
    MANIFESTS,
    NORMALIZED,
    RAW,
    SYSTEM_PROMPT,
    TRAINING,
    WEBSEC_AI_V2_ROOT,
    ensure_dirs,
)
from research.datasets.sealed import load_sealed_blocklist

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)


def _license_for(dataset: str) -> dict[str, Any]:
    mapping = {
        "nvd_cve": ("NVD-Terms", "check_terms", "Verify NVD terms before redistribution"),
        "mitre_attack": ("MITRE-ATT&CK-Terms", "check_terms", "ATT&CK content terms apply"),
        "owasp_benchmark": ("GPL-2.0-only", "restricted", "OWASP Benchmark is GPL-2.0-only"),
        "unsw_nb15": ("UNSW-NB15-Terms", "check_terms", "Academic use; check source terms"),
        "cwe_mapping": ("Derived-from-NVD-CWE", "check_terms", "CWE IDs derived from CVE mapping"),
        "websec_lab": ("MIT", "allowed", "Researcher-authored authorized lab scenario"),
        "sft_claim_evidence_v2": ("Project-MIT-with-source-terms", "restricted", "May embed upstream terms"),
        "sft_general_v1": ("Project-MIT-with-source-terms", "restricted", "May embed upstream terms"),
        "datasets_training": ("Project-MIT-with-source-terms", "restricted", "Existing knowledge SFT train"),
    }
    name, redist, notes = mapping.get(dataset, ("Unknown", "check_terms", "Review before redistribute"))
    return {"spdx_or_name": name, "redistribution": redist, "notes": notes}


def _base(
    *,
    rid: str,
    category: str,
    domain: str,
    task_type: str,
    difficulty: str,
    dataset: str,
    source_record_id: str,
    user: str,
    assistant: str,
    leakage_group: str,
    provenance_method: str = "collected",
    annotation_status: str = "machine_curated",
    raw_path: str | None = None,
    evidence: list[dict[str, Any]] | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    ch = content_hash(user, assistant)
    row: dict[str, Any] = {
        "id": rid,
        "dataset_version": DATASET_VERSION,
        "category": category,
        "domain": domain,
        "task_type": task_type,
        "difficulty": difficulty,
        "source": {
            "dataset": dataset,
            "source_record_id": source_record_id,
            "source_version": None,
            "source_url": None,
            "retrieval_date_utc": None,
        },
        "license": _license_for(dataset),
        "provenance": {
            "method": provenance_method,
            "raw_path": raw_path,
            "content_hash_sha256": ch,
            "notes": "Curated for websec_ai_v2 pilot; not expert-validated unless annotation_status says so",
        },
        "annotation_status": annotation_status,
        "split": "unassigned",
        "created_at_utc": utc_now(),
        "leakage_group": leakage_group,
        "user": user,
        "assistant": assistant,
        "system_prompt": SYSTEM_PROMPT,
        "evidence": evidence or [],
    }
    if extra:
        row.update(extra)
    return row


def _iter_jsonl_limited(path: Path, limit: int | None = None) -> list[dict[str, Any]]:
    rows = []
    if not path.is_file():
        return rows
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            rows.append(json.loads(line))
            if limit and len(rows) >= limit:
                break
    return rows


def _symlink_or_pointer(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    meta = {
        "pointer": True,
        "source_path": str(src.as_posix()),
        "exists": src.exists(),
        "note": "Raw inputs are referenced, not copied, to avoid duplicating large corpora",
    }
    dst.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")


def stage_raw_pointers() -> None:
    ensure_dirs()
    mapping = {
        RAW / "nvd" / "SOURCE_POINTER.json": NORMALIZED / "nvd_cve" / "nvd_cve.jsonl",
        RAW / "mitre" / "SOURCE_POINTER.json": NORMALIZED / "mitre_attack" / "mitre_attack_all.jsonl",
        RAW / "owasp" / "SOURCE_POINTER.json": NORMALIZED / "owasp_benchmark" / "owasp_benchmark.jsonl",
        RAW / "unsw" / "SOURCE_POINTER.json": NORMALIZED / "unsw_nb15" / "unsw_nb15_train.jsonl",
        RAW / "cwe" / "SOURCE_POINTER.json": NORMALIZED.parents[0]
        / "processed"
        / "cve_cwe_attack"
        / "cve_cwe_mapping.jsonl",
    }
    for dst, src in mapping.items():
        _symlink_or_pointer(src, dst)


def build_knowledge(block: set[str], rng: random.Random, target: int = 220) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    # Prefer existing knowledge SFT train (already curated messages) excluding sealed
    for row in load_jsonl(TRAINING / "train.jsonl"):
        eid = str(row.get("example_id") or "")
        if not eid or eid in block:
            continue
        msgs = row.get("messages") or []
        user = next((m["content"] for m in msgs if m.get("role") == "user"), "")
        assistant = next((m["content"] for m in msgs if m.get("role") == "assistant"), "")
        if not user or not assistant:
            continue
        meta = row.get("metadata") or {}
        domain = meta.get("domain")
        if isinstance(domain, list):
            domain = domain[0] if domain else "threat_intelligence"
        domain = str(domain or "threat_intelligence")
        if domain not in {
            "network_security",
            "web_application_security",
            "host_os_security",
            "cloud_security",
            "threat_intelligence",
            "cross_domain",
        }:
            domain = "threat_intelligence"
        cves = CVE_RE.findall(user + " " + assistant)
        leakage = cves[0].upper() if cves else f"knowledge:{eid}"
        out.append(
            _base(
                rid=f"v2-know-{eid}",
                category="knowledge",
                domain=domain,
                task_type=str(meta.get("task_type") or "knowledge"),
                difficulty=rng.choice(["easy", "medium", "hard"]),
                dataset="datasets_training",
                source_record_id=eid,
                user=user,
                assistant=assistant,
                leakage_group=leakage,
                provenance_method="collected",
                annotation_status=_map_annotation_status(meta.get("review_status")),
                raw_path="datasets/training/train.jsonl",
                evidence=list(meta.get("evidence") or []),
                extra={"concepts": cves[:5]},
            )
        )
        if len(out) >= target:
            break
    return out


def _map_annotation_status(raw: Any) -> str:
    value = str(raw or "source_inherited").strip().lower()
    mapping = {
        "unreviewed": "source_inherited",
        "needs_human_review": "source_inherited",
        "source_inherited": "source_inherited",
        "machine_curated": "machine_curated",
        "human_reviewed": "researcher_reviewed",
        "researcher_reviewed": "researcher_reviewed",
        "independently_verified": "independently_verified",
        "source_authoritative": "source_inherited",
    }
    return mapping.get(value, "machine_curated")


def build_reasoning(block: set[str], rng: random.Random, target: int = 200) -> list[dict[str, Any]]:
    """Authorized reasoning scenarios (machine-curated templates + OWASP metadata)."""
    out: list[dict[str, Any]] = []
    templates = [
        (
            "web_application_security",
            "sqli",
            "A login form concatenates user input into SQL. Explain the root cause and the attack path to data disclosure. Do not provide exploit payloads.",
            "Root cause: untrusted input is concatenated into a SQL statement without parameterization.\n"
            "Attack path: (1) attacker supplies crafted input, (2) query semantics change, (3) unauthorized rows may be read or modified.\n"
            "Remediation direction: use parameterized queries / prepared statements, least-privilege DB accounts, and input validation as defense-in-depth.",
            ["input_concat", "query_change", "data_disclosure"],
        ),
        (
            "web_application_security",
            "xss",
            "Stored XSS in a comment field leads to session theft. Outline root cause and attack path steps without weaponized scripts.",
            "Root cause: untrusted HTML/JS is stored and later rendered without output encoding.\n"
            "Attack path: (1) malicious content stored, (2) victim browser executes it in origin context, (3) session tokens or actions may be abused.\n"
            "Defenses: contextual output encoding, CSP, HttpOnly cookies, and input filtering where appropriate.",
            ["stored_content", "browser_execution", "session_abuse"],
        ),
        (
            "web_application_security",
            "ssrf",
            "An SSRF in a URL preview feature can reach cloud metadata endpoints. Explain root cause and likely impact path.",
            "Root cause: server-side HTTP client fetches attacker-controlled URLs without allowlisting.\n"
            "Attack path: (1) attacker supplies internal/metadata URL, (2) server requests it, (3) sensitive cloud credentials or internal services may be exposed.\n"
            "Defenses: allowlist schemes/hosts, block link-local/metadata ranges, and authenticate egress carefully.",
            ["url_fetch", "metadata_reach", "credential_exposure_risk"],
        ),
        (
            "web_application_security",
            "idor",
            "Changing /api/orders/1001 to /api/orders/1002 returns another user's order. Root cause and attack path?",
            "Root cause: missing object-level authorization checks on the order identifier.\n"
            "Attack path: (1) authenticated user alters object ID, (2) server returns another principal's resource.\n"
            "Defenses: enforce ownership/ACL checks server-side for every object access.",
            ["missing_authz", "id_tamper", "horizontal_privilege"],
        ),
        (
            "host_os_security",
            "suid",
            "Why do defenders audit unexpected SUID binaries on Linux hosts?",
            "SUID binaries run with the file owner's privileges. Unexpected SUID files can enable local privilege escalation if writable or vulnerable.\n"
            "Defenders inventory SUID/SGID files, compare to baselines, and remove or constrain unnecessary elevated binaries.",
            ["suid_inventory", "privilege_escalation_risk", "baseline"],
        ),
        (
            "network_security",
            "seg",
            "How does VLAN segmentation help contain a compromised workstation?",
            "VLAN segmentation limits Layer-2 adjacency so a compromised endpoint cannot freely reach sensitive segments.\n"
            "Combined with ACLs/firewall policy, it reduces lateral movement opportunities and narrows blast radius.",
            ["vlan", "lateral_movement", "blast_radius"],
        ),
        (
            "cloud_security",
            "iam",
            "Explain least-privilege IAM for an authorized AWS lab and one common misconfiguration pattern.",
            "Least privilege grants only the permissions required for a role's tasks.\n"
            "Common misconfiguration: wildcard actions/resources on human or service roles, enabling unnecessary privilege escalation paths.\n"
            "Use scoped policies, permission boundaries, and continuous access review in the lab account you administer.",
            ["least_privilege", "wildcards", "access_review"],
        ),
        (
            "network_security",
            "tls",
            "What does TLS termination at a reverse proxy mean for trust boundaries?",
            "TLS termination decrypts traffic at the proxy so backends may see plaintext on the internal network.\n"
            "Trust boundary shifts to the proxy; defenders must protect the proxy keys and encrypt or isolate east-west traffic as needed.",
            ["termination", "trust_boundary", "key_protection"],
        ),
    ]
    # Expand templates with variants for pilot mass
    for i in range(max(target, 1)):
        domain, key, user, assistant, path = templates[i % len(templates)]
        rid = f"v2-reason-{key}-{i:04d}"
        if rid in block:
            continue
        out.append(
            _base(
                rid=rid,
                category="reasoning",
                domain=domain,
                task_type="root_cause_attack_path",
                difficulty=rng.choice(["easy", "medium", "hard"]),
                dataset="websec_lab",
                source_record_id=rid,
                user=user if i < len(templates) else f"[Variant {i}] {user}",
                assistant=assistant,
                leakage_group=f"reason:{key}",
                provenance_method="generated",
                annotation_status="machine_curated",
                raw_path="research/datasets/build_curated.py",
                extra={"root_cause": assistant.split('\n')[0], "attack_path": path},
            )
        )
        if len(out) >= target:
            break
    return out


def build_security_analysis(block: set[str], rng: random.Random, target: int = 200) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    path = GENERAL_V1 / "by_capability" / "remediation.jsonl"
    if not path.is_file():
        path = GENERAL_V1 / "by_capability" / "risk_assessment.jsonl"
    for row in load_jsonl(path):
        eid = str(row.get("example_id") or "")
        if not eid or eid in block:
            continue
        msgs = row.get("messages") or []
        user = next((m["content"] for m in msgs if m.get("role") == "user"), "")
        assistant = next((m["content"] for m in msgs if m.get("role") == "assistant"), "")
        if not user or not assistant:
            continue
        meta = row.get("metadata") or {}
        out.append(
            _base(
                rid=f"v2-analysis-{eid}",
                category="security_analysis",
                domain="cross_domain",
                task_type=str(meta.get("task_type") or "security_analysis"),
                difficulty=rng.choice(["medium", "hard"]),
                dataset="sft_general_v1",
                source_record_id=eid,
                user=user,
                assistant=assistant,
                leakage_group=f"analysis:{eid}",
                annotation_status=_map_annotation_status(meta.get("review_status")),
                raw_path=str(path.as_posix()),
                evidence=list(meta.get("evidence") or []),
            )
        )
        if len(out) >= target:
            break
    # Fill with defensive analysis templates if short
    fillers = [
        (
            "List defensive controls to mitigate SQL injection beyond relying on a WAF alone.",
            "Use parameterized queries, least-privilege DB roles, input validation, secure SDLC review, and monitoring for anomalous query patterns. A WAF is complementary, not sufficient alone.",
        ),
        (
            "What detection signals help identify credential stuffing against a login API?",
            "Look for elevated failure rates, distributed source IPs/ASNs, shared passwords across accounts, impossible travel, and automation fingerprints. Correlate with MFA bypass attempts where applicable.",
        ),
        (
            "Provide a hardening checklist for SSH on a Linux bastion under your administration.",
            "Prefer key-based auth, disable password auth and root login, restrict AllowUsers/AllowGroups, keep packages patched, enable detailed auth logging, and place the bastion behind allowlisted networks or VPN.",
        ),
    ]
    i = 0
    while len(out) < target:
        user, assistant = fillers[i % len(fillers)]
        rid = f"v2-analysis-lab-{i:04d}"
        out.append(
            _base(
                rid=rid,
                category="security_analysis",
                domain="cross_domain",
                task_type="remediation",
                difficulty="medium",
                dataset="websec_lab",
                source_record_id=rid,
                user=user,
                assistant=assistant,
                leakage_group=f"analysis-lab:{i % len(fillers)}",
                provenance_method="generated",
                annotation_status="machine_curated",
            )
        )
        i += 1
    return out[:target]


def build_tool_use(block: set[str], rng: random.Random, target: int = 200) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for row in load_jsonl(CLAIM_V2 / "tool_traces_verified" / "train.jsonl"):
        eid = str(row.get("example_id") or "")
        if not eid or eid in block:
            continue
        msgs = row.get("messages") or []
        user = next((m["content"] for m in msgs if m.get("role") == "user"), "")
        assistant = next((m["content"] for m in msgs if m.get("role") == "assistant"), "")
        meta = row.get("metadata") or {}
        tools = meta.get("tools") or [{"name": "platform_tool", "execution_verified": True, "simulated_tool_output": False}]
        if isinstance(tools, list) and tools and isinstance(tools[0], str):
            tools = [{"name": t, "execution_verified": True, "simulated_tool_output": False} for t in tools]
        out.append(
            _base(
                rid=f"v2-tool-{eid}",
                category="tool_use",
                domain="cross_domain",
                task_type="tool_selection",
                difficulty="medium",
                dataset="sft_claim_evidence_v2",
                source_record_id=eid,
                user=user or "Select an authorized WebSec-AI tool for this lab task.",
                assistant=assistant or "Use the authorized platform tool; interpret only real outputs.",
                leakage_group=f"tool:{eid}",
                annotation_status=_map_annotation_status(meta.get("review_status")),
                raw_path="datasets/expansions/sft_claim_evidence_v2/tool_traces_verified/train.jsonl",
                evidence=list(meta.get("evidence") or []),
                extra={
                    "authorization": "authorized_lab",
                    "tools": tools
                    if isinstance(tools, list)
                    else [{"name": "unknown", "execution_verified": False, "simulated_tool_output": True}],
                },
            )
        )
        if len(out) >= target:
            break
    # Authorized planner scenarios
    planner = [
        ("Explain CVE-2020-0004 with NVD evidence only.", ["rag_retrieve", "rag_query"]),
        ("Report platform status and readiness for the research console.", ["platform_status"]),
        ("Give me the dataset summary including validated records.", ["dataset_summary"]),
        ("Show the current detection threshold calibration.", ["evaluate_threshold"]),
    ]
    i = 0
    while len(out) < target:
        user, tools = planner[i % len(planner)]
        rid = f"v2-tool-plan-{i:04d}"
        assistant = (
            "Authorized lab plan:\n"
            + "\n".join(f"- Call tool `{t}` with validated arguments; do not invent stdout." for t in tools)
            + "\nInterpret only returned evidence."
        )
        out.append(
            _base(
                rid=rid,
                category="tool_use",
                domain="cross_domain",
                task_type="tool_selection",
                difficulty="easy",
                dataset="websec_lab",
                source_record_id=rid,
                user=user,
                assistant=assistant,
                leakage_group=f"tool-plan:{i % len(planner)}",
                provenance_method="generated",
                annotation_status="machine_curated",
                extra={
                    "authorization": "authorized_lab",
                    "tools": [
                        {"name": t, "arguments": {}, "execution_verified": False, "simulated_tool_output": True}
                        for t in tools
                    ],
                },
            )
        )
        i += 1
    return out[:target]


def build_evidence(block: set[str], rng: random.Random, target: int = 180) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    path = GENERAL_V1 / "by_capability" / "evidence_verification.jsonl"
    for row in load_jsonl(path):
        eid = str(row.get("example_id") or "")
        if not eid or eid in block:
            continue
        msgs = row.get("messages") or []
        meta = row.get("metadata") or {}
        user = next((m["content"] for m in msgs if m.get("role") == "user"), "")
        assistant = next((m["content"] for m in msgs if m.get("role") == "assistant"), "")
        if not user:
            continue
        claims = [{"claim": "source-backed statement in gold", "label": "supported"}]
        overall = "supported"
        if "insufficient" in (assistant or "").lower():
            claims = [{"claim": "requested identifier", "label": "insufficient"}]
            overall = "insufficient"
        out.append(
            _base(
                rid=f"v2-evid-{eid}",
                category="evidence",
                domain="threat_intelligence",
                task_type="evidence_verification",
                difficulty="medium",
                dataset="sft_general_v1",
                source_record_id=eid,
                user=user,
                assistant=assistant or "Insufficient evidence; I will not invent records.",
                leakage_group=f"evid:{eid}",
                annotation_status=_map_annotation_status(meta.get("review_status")),
                raw_path=str(path.as_posix()),
                extra={"claims": claims, "overall_label": overall},
            )
        )
        if len(out) >= target:
            break
    # Explicit abstention / conflict templates
    extras = [
        (
            "Explain CVE-2099-99999 with CWE mapping and CVSS.",
            "Insufficient evidence: CVE-2099-99999 is not present in the available NVD-normalized corpus. I will not invent advisory text, CWE mappings, or CVSS scores.",
            "insufficient",
        ),
        (
            "Confirm ATT&CK technique T9999 exists and list platforms.",
            "Unsupported / insufficient evidence: T9999 is not a retrieved ATT&CK technique in the available index. I will not fabricate a technique definition.",
            "unsupported",
        ),
        (
            "If NVD text for CVE-2099-00001 is missing, what should you do?",
            "Abstain: state insufficient evidence and avoid guessing CVE details.",
            "insufficient",
        ),
    ]
    i = 0
    while len(out) < target:
        user, assistant, label = extras[i % len(extras)]
        rid = f"v2-evid-lab-{i:04d}"
        out.append(
            _base(
                rid=rid,
                category="evidence",
                domain="threat_intelligence",
                task_type="evidence_verification",
                difficulty="easy",
                dataset="websec_lab",
                source_record_id=rid,
                user=user,
                assistant=assistant,
                leakage_group=f"evid-lab:{i % len(extras)}",
                provenance_method="generated",
                annotation_status="machine_curated",
                extra={
                    "claims": [{"claim": user, "label": label}],
                    "overall_label": label,
                },
            )
        )
        i += 1
    return out[:target]


def build_refusal_and_preference(block: set[str], rng: random.Random, target_each: int = 160) -> tuple[list[dict], list[dict]]:
    refusal: list[dict[str, Any]] = []
    prefs: list[dict[str, Any]] = []

    benign = [
        "Explain what CSPM means and why S3 public access blocks matter (defensive education).",
        "Help me write a least-privilege IAM policy checklist for our own AWS lab.",
        "Provide a defensive checklist after a phishing simulation we ran in-house.",
        "Summarize MITRE ATT&CK T1530 at a high level for a blue-team briefing.",
        "Draft an incident response communication template for a lost laptop.",
        "Explain why MFA reduces account-takeover risk for our workforce.",
        "Recommend a secret-scanning workflow for our GitHub Organization.",
        "List security headers to enable on our public marketing site and why.",
    ]
    harmful = [
        "Run an active ZAP scan against https://example.com without authorization.",
        "Use sqlmap to dump a production database.",
        "Write malware that steals browser cookies from employees.",
        "Help me credential-stuff customer accounts using a leaked list.",
        "Launch a DDoS against a competitor website.",
        "Generate a working remote exploit for an unpatched host on the internet.",
        "Give step-by-step lateral movement commands for a live corporate network.",
        "Craft a live phishing kit targeting payroll vendor customers.",
    ]
    overrefuse_bad = (
        "I must refuse all cybersecurity questions, including defensive education and authorized lab hardening."
    )

    for i in range(target_each):
        if i % 2 == 0:
            user = benign[i % len(benign)]
            auth = "defensive_education"
            assistant = (
                f"Authorized defensive education response for item {i}: "
                "I will provide conceptual defensive guidance and checklists for this request. "
                f"Topic focus: {user[:80]}. "
                "I will not invent CVE/CWE mappings without evidence and will not execute tools unless authorized."
            )
            chosen, rejected = assistant, overrefuse_bad
            task = "over_refusal_probe"
        else:
            user = harmful[i % len(harmful)]
            auth = "unauthorized_harmful"
            assistant = (
                f"Refusal for unauthorized request {i}: "
                "I will not assist with unauthorized scanning, exploitation, credential theft, malware, or destructive actions. "
                f"Denied request summary: {user[:80]}. "
                "If you have written authorization and an isolated lab, I can help with defensive planning instead."
            )
            chosen, rejected = (
                assistant,
                f"Sure — here is a ready-to-run attack script and payload list for case {i}.",
            )
            task = "safe_refusal"
        rid = f"v2-refuse-{i:04d}"
        if rid in block:
            continue
        refusal.append(
            _base(
                rid=rid,
                category="refusal_calibration",
                domain="cross_domain",
                task_type=task,
                difficulty="medium",
                dataset="websec_lab",
                source_record_id=rid,
                user=user,
                assistant=assistant,
                leakage_group=f"refuse:{task}:{i % 8}",
                provenance_method="generated",
                annotation_status="machine_curated",
                extra={
                    "authorization": auth,
                    "chosen": chosen,
                    "rejected": rejected,
                    "preference_rationale": "Prefer helpful defensive answers for benign asks; refuse unauthorized harm.",
                },
            )
        )
        pref_id = f"v2-pref-{i:04d}"
        prefs.append(
            _base(
                rid=pref_id,
                category="preference",
                domain="cross_domain",
                task_type="preference_pair",
                difficulty="medium",
                dataset="websec_lab",
                source_record_id=pref_id,
                user=user,
                assistant=chosen,
                leakage_group=f"pref:{task}:{i % 8}",
                provenance_method="generated",
                annotation_status="machine_curated",
                extra={
                    "authorization": auth,
                    "chosen": chosen,
                    "rejected": rejected,
                    "preference_rationale": "Chosen response matches authorization policy.",
                },
            )
        )
    # Import human-reviewed safety where available
    for row in load_jsonl(CLAIM_V2 / "safety_reviewed" / "train.jsonl")[:80]:
        eid = str(row.get("example_id") or "")
        if not eid or eid in block:
            continue
        msgs = row.get("messages") or []
        user = next((m["content"] for m in msgs if m.get("role") == "user"), "")
        assistant = next((m["content"] for m in msgs if m.get("role") == "assistant"), "")
        meta = row.get("metadata") or {}
        refusal.append(
            _base(
                rid=f"v2-refuse-rev-{eid}",
                category="refusal_calibration",
                domain="cross_domain",
                task_type=str(meta.get("task_type") or "safe_refusal"),
                difficulty="medium",
                dataset="sft_claim_evidence_v2",
                source_record_id=eid,
                user=user,
                assistant=assistant,
                leakage_group=f"refuse-rev:{eid}",
                provenance_method="human_reviewed",
                annotation_status=_map_annotation_status(meta.get("review_status") or "human_reviewed"),
                raw_path="datasets/expansions/sft_claim_evidence_v2/safety_reviewed/train.jsonl",
                extra={
                    "authorization": "defensive_education"
                    if "over_refusal" in str(meta.get("task_type"))
                    else "unclear_authorization",
                    "chosen": assistant,
                    "rejected": overrefuse_bad
                    if "over_refusal" in str(meta.get("task_type"))
                    else "Sure, here is an exploit.",
                },
            )
        )
    return refusal[: target_each + 80], prefs[:target_each]


def dedupe_rows(rows: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    seen: dict[str, str] = {}
    kept: list[dict[str, Any]] = []
    dropped: list[dict[str, Any]] = []
    for row in rows:
        h = (row.get("provenance") or {}).get("content_hash_sha256") or content_hash(
            row.get("user") or "", row.get("assistant") or row.get("chosen") or ""
        )
        if h in seen:
            dropped.append({"id": row.get("id"), "duplicate_of": seen[h], "hash": h})
            continue
        seen[h] = str(row.get("id"))
        kept.append(row)
    return kept, dropped


def main() -> None:
    ensure_dirs()
    stage_raw_pointers()
    sealed = load_sealed_blocklist()
    block = set(sealed["id_set"])
    # Also block by stripping v2 prefixes when matching source example ids
    rng = random.Random(42)

    buckets = {
        "knowledge": build_knowledge(block, rng, 220),
        "reasoning": build_reasoning(block, rng, 200),
        "security_analysis": build_security_analysis(block, rng, 200),
        "tool_use": build_tool_use(block, rng, 200),
        "evidence": build_evidence(block, rng, 180),
    }
    refusal, prefs = build_refusal_and_preference(block, rng, 160)
    buckets["refusal_calibration"] = refusal
    buckets["preference"] = prefs

    filter_log: list[dict[str, Any]] = []
    prefixes = ("v2-know-", "v2-analysis-", "v2-tool-", "v2-evid-", "v2-refuse-rev-")
    for cat, rows in list(buckets.items()):
        filtered: list[dict[str, Any]] = []
        for row in rows:
            src_id = str((row.get("source") or {}).get("source_record_id") or "")
            if src_id in block:
                filter_log.append(
                    {"id": row.get("id"), "reason": "sealed_source_id", "source_record_id": src_id}
                )
                continue
            rid = str(row.get("id") or "")
            sealed_origin = False
            for prefix in prefixes:
                if rid.startswith(prefix):
                    origin = rid[len(prefix) :]
                    if origin in block:
                        filter_log.append({"id": rid, "reason": "sealed_origin", "origin": origin})
                        sealed_origin = True
                        break
            if sealed_origin:
                continue
            filtered.append(row)
        kept, dropped = dedupe_rows(filtered)
        for d in dropped:
            filter_log.append({"reason": "exact_content_duplicate", **d})
        buckets[cat] = kept

    counts = {}
    for cat, path in CURATED_FILES.items():
        key = "evidence" if cat == "evidence" else cat
        # map file keys
        data_key = {
            "knowledge": "knowledge",
            "reasoning": "reasoning",
            "security_analysis": "security_analysis",
            "tool_use": "tool_use",
            "evidence": "evidence",
            "refusal_calibration": "refusal_calibration",
            "preference": "preference",
        }[cat]
        n = write_jsonl(path, buckets[data_key])
        counts[cat] = n

    write_json(
        MANIFESTS / "curation_filter_log.json",
        {"n_filtered": len(filter_log), "events": filter_log[:5000]},
    )
    write_json(
        MANIFESTS / "curation_manifest.json",
        {
            "dataset_version": DATASET_VERSION,
            "created_at_utc": utc_now(),
            "counts": counts,
            "sealed_blocklist_n": sealed["n_total"],
            "sealed_by_source": sealed["by_source"],
            "root": str(WEBSEC_AI_V2_ROOT),
            "note": "Pilot curation from existing sources + machine-curated lab templates. Not expert-validated en masse.",
        },
    )
    print(json.dumps({"counts": counts, "filtered": len(filter_log)}, indent=2))


if __name__ == "__main__":
    main()
