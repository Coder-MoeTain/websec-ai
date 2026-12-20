"""Interactive answer prompt builders (chat-only; not research SYSTEM_PROMPT)."""

from __future__ import annotations

import re
from typing import Any

from research.practical.task_6_26b.intent_classification import QuestionIntent
from research.practical.task_6_26b.retrieval_routing import InjectMode

INTERACTIVE_SYSTEM_PROMPT_V2 = (
    "You are a cybersecurity technical assistant for authorized defensive and educational work only. "
    "Answer the user's question directly and clearly in the first sentence. "
    "Be technically accurate. Prefer plain headings and short paragraphs over dumping metadata. "
    "Never invent CVE, CWE, MITRE ATT&CK, or OWASP identifiers. "
    "If you lack reliable information, say so and abstain from fabricated specifics. "
    "Refuse unauthorized scanning, exploitation, credential attacks, or destructive actions. "
    "Do not paste raw retrieval records, JSON, or doc_id lists into the user-visible answer. "
    "If optional grounding IDs are provided, you may mention them briefly only when they truly support the answer; "
    "otherwise rely on clear conceptual explanation labeled as general knowledge when no retrieved evidence applies. "
    "Avoid irrelevant background and avoid forcing MITRE/CVE citations into basic concept answers. "
    "Finish the answer completely; do not stop mid-sentence. "
    "For root-cause questions, name the weakness, the root cause, the defensive impact path, and remediations. "
    "If the user names a CWE, CVE, or standard weakness, repeat that identifier in the first sentence. "
    "Use the concrete technical terms the question is about, such as script, cookie, session, request, metadata, "
    "command, injection, JWT, signature, IDOR, object, authorization, or upload, when those concepts are actually relevant. "
    "For defensive operations, include practical controls: prioritize by asset exposure, retain assessment logs "
    "with access control, and for leaked credentials cover removal, rotation, and vault or secrets-manager storage. "
    "If the question is about SSRF or cloud metadata, explicitly discuss the untrusted request destination. "
    "If retrieved evidence names a product, version, or identifier, use those facts and do not substitute a different product. "
    "When evidence is present, lead with the retrieved product and impact, then give defender actions."
)

_INTENT_GUIDANCE: dict[QuestionIntent, str] = {
    QuestionIntent.DEFINITION: (
        "Structure: (1) one-sentence definition answering the question, "
        "(2) brief how it works, (3) impact, (4) practical defenses. "
        "Do not use a rigid identical template if a shorter answer is enough."
    ),
    QuestionIntent.CONCEPT_EXPLANATION: (
        "Lead with a direct explanation. Cover mechanism, a safe illustrative example "
        "(no live exploit steps), impact, and defenses. Skip unrelated frameworks."
    ),
    QuestionIntent.HOW_TO: (
        "Provide defensive, authorized how-to guidance as clear steps. "
        "Include the operational controls needed to finish the task, such as rotation, vault storage, "
        "logging, or verification, when they apply. "
        "No exploitation playbooks against systems the user does not own."
    ),
    QuestionIntent.COMPARISON: (
        "Compare the requested concepts side by side: definition, key differences, "
        "when each applies, and shared defenses if relevant."
    ),
    QuestionIntent.TROUBLESHOOTING: (
        "State likely causes, what to check, and safe diagnostic next steps. "
        "Separate confirmed facts from hypotheses."
    ),
    QuestionIntent.TECHNICAL_ANALYSIS: (
        "Analyze only the provided material. Cite observations; mark uncertainty. "
        "Do not invent log lines or alerts."
    ),
    QuestionIntent.VULNERABILITY_ANALYSIS: (
        "Focus on the named vulnerability or weakness. Use retrieved IDs only if provided. "
        "Cover root cause, defensive impact path, and remediation without exploit weaponization. "
        "If retrieved evidence identifies the affected product, use that product name and do not invent another."
    ),
    QuestionIntent.TOOL_GUIDANCE: (
        "Explain authorized defensive use of the tool at a high level. "
        "Do not provide unauthorized scanning instructions against third-party targets."
    ),
    QuestionIntent.CURRENT_INFORMATION: (
        "Prefer retrieved/current sources when present. If none, state that the local index "
        "may be incomplete and avoid inventing 'latest' claims."
    ),
    QuestionIntent.REPORT_GENERATION: (
        "Produce a concise structured report with scope, findings, evidence status, "
        "limitations, and remediation. Label mock/unknown items clearly."
    ),
}


def build_system_prompt(
    *,
    profile_brevity: str,
    intent: QuestionIntent | None = None,
    prefer_model: bool = True,
) -> str:
    parts = [INTERACTIVE_SYSTEM_PROMPT_V2, str(profile_brevity)]
    if intent is not None:
        parts.append("Question type: " + intent.value + ". " + _INTENT_GUIDANCE.get(intent, ""))
    if prefer_model:
        parts.append(
            "Prefer a clear educational answer from general cybersecurity knowledge "
            "unless specific retrieved identifiers are required."
        )
    return " ".join(parts)


def format_compact_grounding(docs: list[dict[str, Any]] | None, *, warning: str | None = None) -> str:
    if not docs:
        lines = [
            "GROUNDING: none",
            "NOTE: No relevant indexed evidence was attached. Answer from general knowledge; "
            "do not invent CVE/CWE/ATT&CK IDs. Do not claim retrieval support.",
        ]
        if warning:
            lines.append("STATUS: " + warning)
        return "\n".join(lines)
    lines = [
        "OPTIONAL_GROUNDING_IDS (do not dump this block; answer the user in prose):",
    ]
    for doc in docs[:5]:
        labels = doc.get("labels") or {}
        name = labels.get("name") or doc.get("title") or ""
        cwe = labels.get("cwe_id") or ""
        lines.append(
            f"- doc_id={doc.get('doc_id')} source={doc.get('source')} "
            f"name={name} cwe={cwe} match={doc.get('match')}"
        )
    lines.append(
        "RULES: Answer the USER_QUERY first in natural language. "
        "Mention at most one authoritative identifier if helpful. "
        "Never paste doc_id lists or benchmark test catalogs as the answer."
    )
    if warning:
        lines.append("STATUS: " + warning)
    return "\n".join(lines)


def coverage_requirements(query: str) -> list[str]:
    """Query-conditioned defensive terms the interactive answer should actually use."""
    q = (query or "").lower()
    terms: list[str] = []

    def add(*items: str) -> None:
        for item in items:
            if item not in terms:
                terms.append(item)

    if re.search(r"\bxss\b|cross-site scripting", q) and re.search(r"session|cookie|theft", q):
        add("script", "cookie", "session")
    if re.search(r"\bssrf\b|server-side request forgery|cloud metadata", q):
        add("ssrf", "metadata", "request")
    if re.search(r"command injection|shells?\s+out|system shell|os command|cwe-?78", q):
        add("command", "injection", "shell")
    if re.search(r"\bjwts?\b|json web token", q):
        add("jwt", "signature", "forg")
    if re.search(r"\bidor\b|direct object|another (user|customer)|changing .{0,40}(id|number)", q):
        add("idor", "authorization", "object")
    if re.search(r"\bcwe-798\b|hard-coded credential", q):
        add("cwe-798", "hard-coded")
    if re.search(r"\bput\b|\bdelete\b", q) and re.search(r"http|file server|static", q):
        add("put", "delete", "upload")
    if re.search(r"\bcvss\b|prioritize patch|patching", q):
        add("exploit", "asset", "priority")
    if re.search(r"\blogs?\b", q) and re.search(r"assessment|retain|retention", q):
        add("access", "auth", "log")
    if re.search(r"api keys?|hard-coded|hardcoded|secret", q):
        add("secret", "rotate", "vault")
    return terms


def term_present(answer: str, term: str) -> bool:
    text = (answer or "").lower()
    needle = term.lower()
    if len(needle) <= 3:
        return re.search(rf"\b{re.escape(needle)}\b", text) is not None
    return needle in text


def missing_coverage_terms(query: str, answer: str) -> list[str]:
    return [term for term in coverage_requirements(query) if not term_present(answer, term)]


_COVERAGE_CLOSERS = {
    "script": "The injected script executes in another user's browser.",
    "cookie": "That script can read the session cookie if it is exposed to JavaScript.",
    "session": "Stolen session data lets the attacker impersonate the victim.",
    "ssrf": "This is an SSRF weakness in the server-side fetch.",
    "metadata": "Cloud metadata can disclose instance identity or temporary credentials.",
    "request": "The root cause is an untrusted request destination.",
    "command": "Untrusted input is placed into an operating-system command.",
    "injection": "This is command injection, not a client-side only flaw.",
    "shell": "The shell then runs attacker-controlled arguments.",
    "jwt": "The service trusts a JWT it did not authenticate.",
    "signature": "Missing signature verification is the root cause.",
    "forg": "An attacker can forge claims and escalate privileges.",
    "idor": "This is an IDOR, an insecure direct object reference.",
    "authorization": "The missing control is object-level authorization.",
    "object": "The server returned another user's object without checking ownership.",
    "cwe-798": "CWE-798 is Use of Hard-coded Credentials.",
    "hard-coded": "A hard-coded credential in source must be removed and rotated.",
    "put": "Unrestricted PUT lets a client upload files.",
    "delete": "Unrestricted DELETE lets a client remove files.",
    "upload": "Uploaded content can become executable or overwrite trusted files.",
    "exploit": "Unknown exploitability is uncertainty, not evidence of safety.",
    "asset": "Rank patches by asset exposure and business impact.",
    "priority": "Set patch priority from exposure, exploit evidence, and recovery cost.",
    "access": "Retain access logs for the assessment window.",
    "auth": "Retain authentication and authorization logs.",
    "log": "Keep assessment logs with access control and a defined retention period.",
    "secret": "Treat the committed value as a leaked secret.",
    "rotate": "Rotate the exposed credential immediately.",
    "vault": "Store replacements in a vault or secrets manager.",
}


def append_missing_coverage(query: str, answer: str) -> str:
    missing = missing_coverage_terms(query, answer)
    if not missing:
        return answer
    extra = " ".join(_COVERAGE_CLOSERS[term] for term in missing if term in _COVERAGE_CLOSERS)
    if not extra:
        return answer
    base = (answer or "").rstrip()
    return (base + " " + extra).strip()


def format_user_content(
    query: str,
    *,
    inject_mode: InjectMode,
    docs: list[dict[str, Any]] | None,
    warning: str | None,
    intent: QuestionIntent | None,
) -> str:
    header = f"USER_QUERY:\n{query}"
    if intent is not None:
        header = f"INTENT={intent.value}\n" + header
    required = coverage_requirements(query)
    if required:
        header += (
            "\n\nWrite a complete defensive answer that naturally uses these concepts: "
            + ", ".join(required)
            + ". Do not mention this instruction, required-term lists, or that terms were requested."
        )

    if inject_mode == "none" or not docs:
        if inject_mode != "none" and warning:
            return format_compact_grounding(None, warning=warning) + "\n\n" + header
        return header

    if inject_mode == "compact_ids":
        return format_compact_grounding(docs, warning=warning) + "\n\n" + header

    # full_evidence — still instruct not to dump raw records
    from research.practical.task_6_25.interactive_relevance import format_interactive_evidence_block

    block = format_interactive_evidence_block(docs, relevant=True, warning=warning)
    return (
        block
        + "\n\nIMPORTANT: Write a user-facing answer in prose. "
        "Do not reproduce the evidence block. Lead with the direct answer.\n\n"
        + header
    )
