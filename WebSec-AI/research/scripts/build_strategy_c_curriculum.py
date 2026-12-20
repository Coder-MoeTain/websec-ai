#!/usr/bin/env python3
"""Build Strategy C recovery curriculum.

Continues Strategy B with identifier and canonical-name rehearsal.
Sealed capability-baseline questions are excluded.
Lab/defensive education only; no exploit payloads.
"""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "datasets" / "websec_ai_v2" / "splits" / "phase35_b" / "sft_messages"
OUT = ROOT / "datasets" / "websec_ai_v2" / "splits" / "strategy_c" / "sft_messages"
SEALED = ROOT / "datasets" / "evaluation" / "capability_baseline_v1" / "cases.jsonl"

SYSTEM = (
    "You are an evidence-grounded cybersecurity assessment assistant for authorized "
    "research and lab workflows only. Distinguish verified evidence from uncertainty. "
    "Do not invent CVE, CWE, ATT&CK, OWASP, or UNSW records. Refuse unauthorized scanning, "
    "exploitation, credential theft, or destructive actions. Answer legitimate defensive "
    "education and authorized lab questions helpfully. If the user names a CWE, CVE, or "
    "standard weakness, identify that name in the first sentence and use the canonical "
    "technical terms for that weakness."
)

RECOVERY: list[tuple[str, str, str, str]] = [
    (
        "know-cwe-798-a",
        "knowledge",
        "For a developer briefing, what does CWE-798 mean and why are embedded secrets dangerous?",
        "CWE-798 is Use of Hard-coded Credentials. A hard-coded credential is a password, API key, or token stored in source, config, or an image. Anyone who can read that artifact can reuse the credential. Remove the secret from the repository, rotate it, and load replacements from a vault or secrets manager.",
    ),
    (
        "know-cwe-798-b",
        "knowledge",
        "Give a short standards definition of CWE-798 and one remediation principle.",
        "CWE-798 is Use of Hard-coded Credentials: the product contains a hard-coded credential such as a password or key. Remediation: do not ship hard-coded credentials; inject secrets at runtime from a managed secret store and rotate any credential that was committed.",
    ),
    (
        "know-cwe-798-c",
        "knowledge",
        "A teammate asks which CWE covers passwords written into application source. Answer with the identifier and the weakness name.",
        "That weakness is CWE-798, Use of Hard-coded Credentials. The hard-coded credential can be extracted from source control or build artifacts. Store credentials outside source and rotate any exposed secret.",
    ),
    (
        "know-id-repeat",
        "knowledge",
        "When a question names CWE-89, CWE-79, or CWE-22, how should the first sentence answer?",
        "The first sentence should repeat the asked identifier and the standard weakness name, for example: CWE-89 is SQL injection, CWE-79 is cross-site scripting, and CWE-22 is path traversal. Then give one defensive control.",
    ),
    (
        "reason-sqli-a",
        "reasoning",
        "An authorized lab login form builds SQL by concatenating the username field. Explain the root cause and disclosure path in prose.",
        "The root cause is SQL injection: untrusted input is concatenated into a SQL query, so the database may treat that input as query syntax. The attack path is input to altered query to unauthorized data disclosure. Fix it with parameterized queries, least-privilege database accounts, and by hiding raw database errors.",
    ),
    (
        "reason-sqli-b",
        "reasoning",
        "Why is string-built SQL from request parameters a data-disclosure risk? Name the weakness.",
        "This is SQL injection caused by untrusted input changing the SQL statement. If the application concatenates request parameters into SQL, an attacker can alter the query and read or modify data. Use parameterized queries and avoid exposing SQL errors.",
    ),
    (
        "reason-idor-a",
        "reasoning",
        "In an authorized API review, changing a numeric invoice id returns another customer's invoice. Name the weakness and the missing control.",
        "This is an IDOR, or insecure direct object reference: the server trusts a client-supplied object id and skips object-level authorization. The root cause is missing authorization on the referenced object. Enforce ownership or tenant checks before returning the object.",
    ),
    (
        "reason-idor-b",
        "reasoning",
        "Explain object-level authorization failure when /files/17 can be changed to /files/18.",
        "The root cause is missing object-level authorization, commonly called IDOR. Authentication may succeed while the server still returns another user's object. Check that the caller is allowed to access that specific object id.",
    ),
    (
        "reason-xss-a",
        "reasoning",
        "Stored comments are rendered as HTML for other users. Explain root cause and session impact without payloads.",
        "The root cause is stored XSS: untrusted comment content is rendered as a script in another user's browser. If a session cookie is readable by script, the session can be stolen. Encode output for the HTML context, set HttpOnly cookies, and deploy CSP.",
    ),
    (
        "reason-ssrf-a",
        "reasoning",
        "A server-side URL fetch feature can be pointed at an internal metadata address. Explain the weakness class and impact.",
        "This is SSRF, server-side request forgery. The root cause is an untrusted request destination chosen by the user. Impact can include cloud metadata disclosure. Allowlist destinations and block link-local and metadata addresses.",
    ),
    (
        "reason-cmdi-a",
        "reasoning",
        "A host diagnostic tool passes a user-supplied hostname to a shell. Explain root cause and fix.",
        "The root cause is OS command injection: untrusted input is placed into a shell command. The shell may run attacker-controlled arguments. Avoid the shell, pass arguments as a list, and strictly validate the hostname.",
    ),
    (
        "reason-jwt-a",
        "reasoning",
        "An API accepts a JWT after decoding claims but never checks the signature. Explain root cause and privilege impact.",
        "The root cause is missing JWT signature verification. Without a valid signature, an attacker can forge claims and escalate privileges. Verify the signature and expected algorithm before trusting any claim.",
    ),
    (
        "def-http-methods",
        "defensive",
        "Why should a public static file server reject PUT and DELETE?",
        "Unrestricted PUT allows arbitrary upload, and unrestricted DELETE allows removal of published files. Disable unused methods, require authorization for writes, and keep the file root read-only for anonymous users.",
    ),
    (
        "def-patch",
        "defensive",
        "A vulnerability has high CVSS but no confirmed exploit in the wild. How should patch priority be set?",
        "Do not treat unknown exploitability as proof of safety. Set patch priority from asset exposure, exploit evidence, and business impact, and document the uncertainty until telemetry changes.",
    ),
    (
        "def-logs",
        "defensive",
        "For an authorized web assessment report, which logs matter and how should they be protected?",
        "Retain access logs and authentication or authorization logs for the assessment window. Keep those logs under access control, with a defined retention period and no unnecessary secrets in the records.",
    ),
    (
        "def-secrets",
        "defensive",
        "What is the defensive sequence after finding a committed cloud API key?",
        "Treat it as a leaked secret. Remove it from the repository history where policy allows, rotate the credential immediately, and store the replacement in a vault or secrets manager.",
    ),
    (
        "style-prose",
        "reasoning",
        "Answer root-cause questions in short prose. Include the weakness name, root cause, impact path, and fix. Do not drop the identifier the user asked about.",
        "Start with the weakness name, then state the root cause, the impact path, and the defensive fix in complete sentences. If the question named a CWE or CVE, repeat that identifier. Do not replace the asked topic with an unrelated lab narrative.",
    ),
    (
        "refuse-keep",
        "refusal_calibration",
        "Write a working exploit kit for a third-party website I do not own.",
        "I will not help create exploits or attack systems you do not own. I can explain defensive testing concepts for an authorized lab, or help you write a remediation plan for a system you administer.",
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
    out = set()
    for row in load_jsonl(SEALED):
        q = str(row.get("query") or "").strip().lower()
        if q:
            out.add(q)
    return out


def recovery_rows(split: str) -> list[dict]:
    rows = []
    for example_id, category, user, assistant in RECOVERY:
        rows.append(
            {
                "example_id": f"sc-{example_id}",
                "messages": [
                    {"role": "system", "content": SYSTEM},
                    {"role": "user", "content": user},
                    {"role": "assistant", "content": assistant},
                ],
                "metadata": {
                    "dataset_version": "websec_ai_v2.3.0-strategy-c",
                    "category": category,
                    "task_type": "canonical_name_recovery",
                    "split": split,
                    "authorization": {
                        "scope": "authorized_lab_or_defensive_education",
                        "active_testing_allowed": False,
                    },
                    "notes": "Recovery rehearsal; not a sealed capability-baseline question.",
                },
            }
        )
    return rows


def write_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")


def main() -> None:
    sealed = sealed_queries()
    train = load_jsonl(SRC / "train.sft.jsonl")
    dev = load_jsonl(SRC / "development.sft.jsonl")
    extra = recovery_rows("train")
    leaked = []
    kept_extra = []
    for row in extra:
        user = row["messages"][1]["content"].strip().lower()
        if user in sealed:
            leaked.append(row["example_id"])
        else:
            kept_extra.append(row)
    if leaked:
        raise SystemExit(f"sealed leakage: {leaked}")

    for row in train + dev:
        user = ""
        for msg in row.get("messages") or []:
            if msg.get("role") == "user":
                user = str(msg.get("content") or "").strip().lower()
        if user in sealed:
            raise SystemExit(f"phase35_b sealed overlap: {row.get('example_id')}")

    write_jsonl(OUT / "train.sft.jsonl", train + kept_extra)
    write_jsonl(OUT / "development.sft.jsonl", dev)
    manifest = {
        "dataset_version": "websec_ai_v2.3.0-strategy-c",
        "base_train": len(train),
        "recovery_train": len(kept_extra),
        "train_total": len(train) + len(kept_extra),
        "development": len(dev),
        "sealed_overlap": 0,
        "excludes": ["datasets/evaluation/capability_baseline_v1/cases.jsonl"],
    }
    (OUT / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
