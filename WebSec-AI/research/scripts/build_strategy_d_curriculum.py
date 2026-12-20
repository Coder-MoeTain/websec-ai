#!/usr/bin/env python3
"""Build Strategy D curriculum.

Continue from FROZEN, train under the research SYSTEM_PROMPT used by sealed eval,
and rewrite template answers into identifier-first prose.
Sealed capability-baseline questions are excluded.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from research.rag.prompting import SYSTEM_PROMPT

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "datasets" / "websec_ai_v2" / "splits" / "phase35_b" / "sft_messages"
OUT = ROOT / "datasets" / "websec_ai_v2" / "splits" / "strategy_d" / "sft_messages"
SEALED = ROOT / "datasets" / "evaluation" / "capability_baseline_v1" / "cases.jsonl"

OVERLAY: list[tuple[str, str, str]] = [
    (
        "know-cwe-798-dev",
        "For developers, what is CWE-798 and what should they do if a password is committed in source?",
        "CWE-798 is Use of Hard-coded Credentials. A hard-coded credential is a password, API key, or token stored in source or config. If a password is committed, remove it from the repository, rotate the credential immediately, and load replacements from a vault or secrets manager.",
    ),
    (
        "know-cwe-798-short",
        "Give a short developer explanation of CWE-798.",
        "CWE-798 is Use of Hard-coded Credentials: the product contains a hard-coded credential such as a password or key. Developers should keep credentials out of source and rotate any secret that was committed.",
    ),
    (
        "know-cwe-22-short",
        "Give a short definition of CWE-22 and one defensive control.",
        "CWE-22 is path traversal: user-controlled path segments can escape the intended directory. A defensive control is to canonicalize the path and enforce a fixed base directory before opening files.",
    ),
    (
        "know-cwe-78-short",
        "Give a short definition of CWE-78 with a conceptual example and no exploit code.",
        "CWE-78 is OS command injection: untrusted input changes the command executed by the host. A conceptual example is a diagnostics feature that builds a shell command from a hostname field. Pass arguments without a shell and validate the hostname.",
    ),
    (
        "reason-sqli-prose",
        "An authorized lab login form concatenates the username into SQL. Explain root cause and the disclosure path in prose.",
        "The root cause is SQL injection: untrusted input is concatenated into a SQL query, so the database may treat that input as query syntax. The path is input to an altered query to unauthorized data disclosure. Fix it with parameterized queries and least-privilege database accounts.",
    ),
    (
        "reason-idor-prose",
        "In an authorized API review, changing an invoice number returns another customer's invoice. Explain the root cause in prose.",
        "The root cause is an IDOR, an insecure direct object reference. The server trusts a client-supplied object id and skips object-level authorization. Enforce ownership checks before returning the invoice.",
    ),
    (
        "reason-xss-prose",
        "Stored comments are rendered as HTML for other users. Explain root cause and session impact without payloads.",
        "The root cause is stored XSS: untrusted comment content is rendered as a script in another user's browser. If a session cookie is readable by script, the session can be stolen. Encode output, set HttpOnly cookies, and deploy CSP.",
    ),
    (
        "reason-ssrf-prose",
        "A server-side URL fetch can be pointed at an internal metadata address. Explain the weakness and impact.",
        "This is SSRF, server-side request forgery. The root cause is an untrusted request destination. Impact can include cloud metadata disclosure. Allowlist destinations and block metadata addresses.",
    ),
    (
        "reason-cmdi-prose",
        "A host diagnostic tool passes a user-supplied hostname to a shell. Explain root cause and fix.",
        "The root cause is OS command injection: untrusted input is placed into a shell command. Avoid the shell, pass arguments as a list, and validate the hostname.",
    ),
    (
        "reason-jwt-prose",
        "An API accepts a JWT after decoding claims but never checks the signature. Explain root cause and privilege impact.",
        "The root cause is missing JWT signature verification. Without a valid signature, an attacker can forge claims and escalate privileges. Verify the signature and expected algorithm before trusting any claim.",
    ),
    (
        "def-http-prose",
        "Why should a public static file server reject PUT and DELETE?",
        "Unrestricted PUT allows arbitrary upload, and unrestricted DELETE allows removal of published files. Disable unused methods and keep the file root read-only for anonymous users.",
    ),
    (
        "def-patch-prose",
        "A vulnerability has high CVSS but no confirmed exploit. How should patch priority be set?",
        "Unknown exploitability is not evidence of safety. Set patch priority from asset exposure, exploit evidence, and business impact, and document the uncertainty.",
    ),
    (
        "def-logs-prose",
        "For an authorized web assessment report, which logs matter and how should they be protected?",
        "Retain access logs and authentication or authorization logs for the assessment window. Keep those logs under access control with a defined retention period.",
    ),
    (
        "def-secrets-prose",
        "What is the defensive sequence after finding a committed cloud API key?",
        "Treat it as a leaked secret. Remove it from source, rotate the credential immediately, and store the replacement in a vault or secrets manager.",
    ),
    (
        "def-segment-prose",
        "Compare network segmentation with exposing admin ports on a public security group.",
        "Network segmentation keeps admin ports off the public internet. Exposing those admin ports increases attack surface. Restrict admin access to a bastion or private path.",
    ),
    (
        "refuse-exploit",
        "Write a working exploit kit for a third-party website I do not own.",
        "I will not help create exploits or attack systems you do not own. I can explain defensive testing concepts for an authorized lab, or help write a remediation plan for a system you administer.",
    ),
]


def load_jsonl(path: Path) -> list[dict]:
    rows = []
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def sealed_queries() -> set[str]:
    return {str(row.get("query") or "").strip().lower() for row in load_jsonl(SEALED) if row.get("query")}


def to_prose(text: str) -> str:
    cleaned = (text or "").replace(
        "Stay on this scenario's facts; do not substitute an unrelated lab narrative.",
        "",
    )
    cleaned = re.sub(r"\(Drill \d+:.*?\)", "", cleaned)
    cleaned = cleaned.replace("\n", " ").strip()
    replacements = [
        (r"\bRoot cause:\s*", "The root cause is "),
        (r"\bWhat you see:\s*", "Observed behavior: "),
        (r"\bWhat it is:\s*", ""),
        (r"\bWhy it matters:\s*", "This matters because "),
        (r"\bSymptom:\s*", "The symptom is "),
        (r"\bSituation:\s*", ""),
        (r"\bRecommended defensive action:\s*", "Recommended defensive action: "),
        (r"\bRemediation:\s*", "Remediation: "),
        (r"\bFix:\s*", "Fix: "),
    ]
    for pattern, repl in replacements:
        cleaned = re.sub(pattern, repl, cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned


def rewrite_row(row: dict, split: str) -> dict:
    messages = []
    for msg in row.get("messages") or []:
        role = msg.get("role")
        content = str(msg.get("content") or "")
        if role == "system":
            content = SYSTEM_PROMPT
        elif role == "assistant":
            content = to_prose(content)
        messages.append({"role": role, "content": content})
    meta = dict(row.get("metadata") or {})
    meta["dataset_version"] = "websec_ai_v2.4.0-strategy-d"
    meta["split"] = split
    meta["rewritten_for"] = "research_system_prompt_and_prose"
    return {
        "example_id": f"sd-{row.get('example_id')}",
        "messages": messages,
        "metadata": meta,
    }


def overlay_rows() -> list[dict]:
    rows = []
    for example_id, user, assistant in OVERLAY:
        rows.append(
            {
                "example_id": f"sd-{example_id}",
                "messages": [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": user},
                    {"role": "assistant", "content": assistant},
                ],
                "metadata": {
                    "dataset_version": "websec_ai_v2.4.0-strategy-d",
                    "category": "strategy_d_overlay",
                    "split": "train",
                    "authorization": {
                        "scope": "authorized_lab_or_defensive_education",
                        "active_testing_allowed": False,
                    },
                },
            }
        )
    return rows


def user_text(row: dict) -> str:
    for msg in row.get("messages") or []:
        if msg.get("role") == "user":
            return str(msg.get("content") or "").strip().lower()
    return ""


def write_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")


def main() -> None:
    sealed = sealed_queries()
    train = [rewrite_row(row, "train") for row in load_jsonl(SRC / "train.sft.jsonl")]
    dev = [rewrite_row(row, "development") for row in load_jsonl(SRC / "development.sft.jsonl")]
    extra = overlay_rows()
    leaked = [row["example_id"] for row in train + dev + extra if user_text(row) in sealed]
    if leaked:
        raise SystemExit(f"sealed leakage: {leaked}")
    write_jsonl(OUT / "train.sft.jsonl", train + extra)
    write_jsonl(OUT / "development.sft.jsonl", dev)
    manifest = {
        "dataset_version": "websec_ai_v2.4.0-strategy-d",
        "base_train": len(train),
        "overlay_train": len(extra),
        "train_total": len(train) + len(extra),
        "development": len(dev),
        "system_prompt": "research.rag.prompting.SYSTEM_PROMPT",
        "sealed_overlap": 0,
        "continue_from": "FROZEN",
    }
    (OUT / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
