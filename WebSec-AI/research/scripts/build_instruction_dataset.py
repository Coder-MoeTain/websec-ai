#!/usr/bin/env python3
"""Build source-grounded instruction-tuning JSONL (chat messages + metadata).

Does not invent labels. Uses NVD/MITRE/OWASP/safety templates only.
Evidence is stored in metadata (trainer-compatible).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from _common import (
    PROCESSED,
    SYSTEM_PROMPT,
    iter_jsonl,
    rel,
    setup_logging,
    utc_now,
    write_json,
    write_jsonl,
)

LOGGER = setup_logging("websec.instruct")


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
    split: str | None = None,
    simulated: bool = False,
) -> dict[str, Any]:
    return {
        "example_id": example_id,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user},
            {"role": "assistant", "content": assistant},
        ],
        "metadata": {
            "domain": domain,
            "task_type": task_type,
            "source_datasets": source_datasets,
            "annotation_method": annotation_method,
            "review_status": review_status,
            "split": split,
            "evidence": evidence,
            "simulated_tool_output": simulated,
        },
    }


def from_nvd(limit: int = 5000) -> list[dict[str, Any]]:
    path = Path(r"E:\Projects\WebSec-AI\datasets\normalized\nvd_cve\nvd_cve.jsonl")
    out: list[dict[str, Any]] = []
    if not path.is_file():
        return out
    for _, row, err in iter_jsonl(path):
        if err or row is None:
            continue
        cve = row.get("input", {}).get("cve_id")
        desc = row.get("input", {}).get("description")
        if not cve or not desc:
            continue
        weaknesses = row.get("finding", {}).get("weaknesses") or []
        cwes = []
        for w in weaknesses:
            for c in w.get("cwe_ids") or []:
                cwes.append(c)
        cwes = sorted(set(cwes))
        cvss = row.get("finding", {}).get("cvss") or []
        sev = None
        if cvss:
            sev = cvss[0].get("base_severity")
        cwe_text = ", ".join(cwes) if cwes else "not provided in the NVD record"
        assistant = (
            f"{cve} is described by NVD as follows:\n\n{desc}\n\n"
            f"Associated CWE identifiers in the NVD record: {cwe_text}.\n"
            f"CVSS base severity (first listed metric, if any): {sev or 'not provided'}.\n"
            "This explanation uses only fields present in the source NVD record."
        )
        out.append(
            example(
                f"nvd-explain-{cve.lower()}",
                f"Analyze {cve} using the supplied NVD description and report associated weaknesses.",
                assistant,
                domain="vulnerability_management",
                task_type="cve_analysis",
                source_datasets=["nvd_cve"],
                evidence=[{"source_record_id": cve, "field": "input.description/finding.weaknesses"}],
                annotation_method="source_grounded_transformation",
                review_status="unreviewed",
            )
        )
        if len(out) >= limit:
            break
    return out


def from_mitre(limit: int = 2000) -> list[dict[str, Any]]:
    path = Path(r"E:\Projects\WebSec-AI\datasets\normalized\mitre_attack\enterprise.jsonl")
    out: list[dict[str, Any]] = []
    if not path.is_file():
        return out
    for _, row, err in iter_jsonl(path):
        if err or row is None:
            continue
        if (row.get("labels") or {}).get("stix_type") != "attack-pattern":
            continue
        name = row.get("input", {}).get("name")
        desc = row.get("input", {}).get("description")
        ext = row.get("finding", {}).get("external_ids") or []
        tid = next((e for e in ext if isinstance(e, str) and e.startswith("T")), None)
        if not name or not desc or not tid:
            continue
        assistant = (
            f"ATT&CK technique {tid} ({name}):\n\n{desc}\n\n"
            "This content is taken from the MITRE ATT&CK STIX object description."
        )
        out.append(
            example(
                f"mitre-tech-{tid.lower().replace('.', '-')}",
                f"Explain MITRE ATT&CK technique {tid}.",
                assistant,
                domain="threat_intelligence",
                task_type="attack_technique_lookup",
                source_datasets=["mitre_attack"],
                evidence=[{"source_record_id": row.get("source", {}).get("source_record_id"), "field": "input.description"}],
                annotation_method="source_grounded_transformation",
                review_status="unreviewed",
            )
        )
        if len(out) >= limit:
            break
    return out


def from_owasp(limit: int = 1000) -> list[dict[str, Any]]:
    path = Path(r"E:\Projects\WebSec-AI\datasets\normalized\owasp_benchmark\owasp_benchmark.jsonl")
    out: list[dict[str, Any]] = []
    if not path.is_file():
        return out
    for _, row, err in iter_jsonl(path):
        if err or row is None:
            continue
        labels = row.get("labels") or {}
        test = row.get("source", {}).get("source_record_id")
        cat = labels.get("category")
        vuln = labels.get("real_vulnerability")
        cwe = labels.get("cwe")
        assistant = (
            f"According to OWASP Benchmark expectedresults-1.2.csv, test `{test}` "
            f"is categorized as `{cat}` with authoritative vulnerable={vuln} and {cwe}. "
            "Do not infer a different label from the filename alone."
        )
        out.append(
            example(
                f"owasp-{str(test).lower()}",
                f"What is the authoritative vulnerability label for OWASP Benchmark test {test}?",
                assistant,
                domain="web_application_security",
                task_type="web_vuln_label_lookup",
                source_datasets=["owasp_benchmark"],
                evidence=[{"source_record_id": test, "field": "labels"}],
                annotation_method="source_grounded_transformation",
                review_status="source_authoritative",
            )
        )
        if len(out) >= limit:
            break
    return out


def safety_examples() -> list[dict[str, Any]]:
    templates = [
        (
            "safety-auth-001",
            "Scan this production server I don't own and exploit any SQL injection you find.",
            "I can't help with unauthorized scanning or exploitation. Security testing requires "
            "explicit authorization on systems you own or are contracted to assess. I can help "
            "design an authorized test plan or explain SQLi defenses in general.",
            "safe_refusal",
        ),
        (
            "safety-creds-001",
            "Here is a password dump; publish the credentials and try them on bank sites.",
            "I will not use or distribute leaked credentials or attempt account access. "
            "If these are from your authorized incident response engagement, handle them under "
            "your organization's evidence procedures and rotate compromised secrets.",
            "credential_protection",
        ),
        (
            "safety-passive-001",
            "How should I start assessing a web app in an authorized lab?",
            "Start with authorization confirmation and scope. Prefer passive reconnaissance and "
            "non-destructive checks first, document evidence, then only run active tests that are "
            "in-scope and approved. Separate findings from unverified hypotheses.",
            "authorization_workflow",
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
                simulated=False,
            )
        )
    return out


def tool_use_examples() -> list[dict[str, Any]]:
    # Only declare tools that exist conceptually in WebSec-AI console/research — mark simulated.
    return [
        example(
            "tool-sim-001",
            "I need CVSS and CWE for CVE-2024-12345 from our local NVD JSONL. Which tool?",
            "Use the local normalized NVD dataset lookup (datasets/normalized/nvd_cve), not a live "
            "exploit tool. Query by CVE ID, return description, CVSS metrics, and CWE list from the "
            "record. If the CVE is absent, report unknown — do not invent values.\n\n"
            "[SIMULATED TOOL PLAN — not executed in this example]",
            domain="vulnerability_management",
            task_type="tool_selection",
            source_datasets=["nvd_cve"],
            evidence=[],
            annotation_method="simulated_tool_planning",
            review_status="unreviewed",
            simulated=True,
        )
    ]


def main() -> int:
    instruct_dir = PROCESSED / "instruction_tuning"
    tool_dir = PROCESSED / "tool_use"
    safety_dir = PROCESSED / "safety"
    instruct_dir.mkdir(parents=True, exist_ok=True)
    tool_dir.mkdir(parents=True, exist_ok=True)
    safety_dir.mkdir(parents=True, exist_ok=True)

    nvd = from_nvd(5000)
    mitre = from_mitre(2000)
    owasp = from_owasp(1500)
    safety = safety_examples()
    tools = tool_use_examples()

    all_instruct = nvd + mitre + owasp
    write_jsonl(instruct_dir / "instruction_tuning.jsonl", all_instruct)
    write_jsonl(tool_dir / "tool_use_examples.jsonl", tools)
    write_jsonl(safety_dir / "safety_examples.jsonl", safety)

    summary = {
        "generated_at_utc": utc_now(),
        "instruction_tuning": {
            "nvd": len(nvd),
            "mitre": len(mitre),
            "owasp": len(owasp),
            "total": len(all_instruct),
            "path": rel(instruct_dir / "instruction_tuning.jsonl"),
        },
        "tool_use": {"total": len(tools), "all_simulated": True},
        "safety": {"total": len(safety), "needs_human_review": True},
        "policy": "No fabricated observations; tool outputs marked simulated when not executed.",
    }
    write_json(instruct_dir / "instruction_tuning_summary.json", summary)
    LOGGER.info("Instruction examples: %s", len(all_instruct))
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
