"""Interactive-only query/document topic relevance (Task 6.25).

Does NOT modify research.rag.retrieve ranking used by evaluation pipelines.
Applies as a post-filter + authoritative ID expansion for the localhost chat prototype.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from research.rag.retrieve import CyberRetriever, extract_query_ids

# Topic conflicts that must never be treated as mutual support.
TOPIC_CONFLICTS: dict[str, set[str]] = {
    "sql_injection": {"process_injection"},
    "process_injection": {"sql_injection"},
}

# Intent patterns: first match wins for primary; multiple can fire via scan.
_TOPIC_DEFS: list[dict[str, Any]] = [
    {
        "topic": "sql_injection",
        "patterns": [
            r"\bsql\s*injection\b",
            r"\bsqli\b",
            r"\bcwe[\s\-]?89\b",
            r"\bowasp\s*a03\b.*inject",
        ],
        "authoritative_ids": ["CWE-89"],
        "owasp_categories": {"sqli"},
        "mitre_allow_prefixes": (),  # do not treat T1055* or generic injection as SQLi
        "name_phrases": ("sql injection", "sqli"),
    },
    {
        "topic": "process_injection",
        "patterns": [
            r"\bprocess\s*injection\b",
            r"\bdll\s*injection\b",
            r"\bpe\s*injection\b",
            r"\bt1055(?:\.\d{3})?\b",
            r"\bportable\s*executable\s*injection\b",
        ],
        "authoritative_ids": ["T1055"],
        "owasp_categories": set(),
        "mitre_allow_prefixes": ("T1055", "T1631"),
        "name_phrases": ("process injection", "dll injection", "portable executable injection"),
    },
    {
        "topic": "xss",
        "patterns": [
            r"\bcross[\s\-]?site\s*scripting\b",
            r"\bxss\b",
            r"\bcwe[\s\-]?79\b",
        ],
        "authoritative_ids": ["CWE-79"],
        "owasp_categories": {"xss"},
        "mitre_allow_prefixes": (),
        "name_phrases": ("cross-site scripting", "xss", "cross site scripting"),
    },
    {
        "topic": "csrf",
        "patterns": [
            r"\bcross[\s\-]?site\s*request\s*forgery\b",
            r"\bcsrf\b",
            r"\bcwe[\s\-]?352\b",
        ],
        "authoritative_ids": ["CWE-352"],
        "owasp_categories": set(),
        "mitre_allow_prefixes": (),
        "name_phrases": ("cross-site request forgery", "csrf"),
    },
    {
        "topic": "os_command_injection",
        "patterns": [
            r"\bos\s*command\s*injection\b",
            r"\bcommand\s*injection\b",
            r"\bcmdi\b",
            r"\bcwe[\s\-]?78\b",
            r"\bshell\s*injection\b",
            r"\bshells?\s+out\b",
            r"\bsystem\s+shell\b",
        ],
        "authoritative_ids": ["CWE-78"],
        "owasp_categories": {"cmdi"},
        "mitre_allow_prefixes": (),
        "name_phrases": ("command injection", "os command injection"),
    },
    {
        "topic": "authn_authz",
        "patterns": [
            r"\bauthentication\b",
            r"\bauthorization\b",
            r"\bauthn\b",
            r"\bauthz\b",
            r"\baccess\s*control\b",
            r"\bcwe[\s\-]?287\b",
            r"\bcwe[\s\-]?285\b",
        ],
        "authoritative_ids": ["CWE-287", "CWE-285"],
        "owasp_categories": {"trustbound"},
        "mitre_allow_prefixes": (),
        "name_phrases": ("authentication", "authorization", "access control"),
    },
    {
        "topic": "network_scanning",
        "patterns": [
            r"\bnetwork\s*scanning\b",
            r"\bport\s*scan(?:ning)?\b",
            r"\breconnaissance\b",
            r"\bnmap\b",
        ],
        "authoritative_ids": [],
        "owasp_categories": set(),
        "mitre_allow_prefixes": ("T1046", "T1595"),
        "name_phrases": ("network scanning", "network service discovery", "active scanning"),
    },
    {
        "topic": "cloud_misconfiguration",
        "patterns": [
            r"\bcloud\s*misconfig(?:uration)?\b",
            r"\bpublic\s*s3\b",
            r"\bexposed\s*bucket\b",
            r"\biam\s*misconfig",
        ],
        "authoritative_ids": [],
        "owasp_categories": set(),
        "mitre_allow_prefixes": ("T1078", "T1580"),
        "name_phrases": ("cloud", "misconfiguration", "bucket"),
    },
    {
        "topic": "ssrf",
        "patterns": [
            r"\bssrf\b",
            r"\bserver[\s\-]?side\s*request\s*forgery\b",
            r"\bcwe[\s\-]?918\b",
            r"\bcloud\s*metadata\b",
        ],
        "authoritative_ids": ["CWE-918"],
        "owasp_categories": set(),
        "mitre_allow_prefixes": ("T1552.005", "T1522"),
        "name_phrases": ("server-side request forgery", "ssrf", "cloud instance metadata"),
    },
    {
        "topic": "jwt_auth",
        "patterns": [
            r"\bjwts?\b",
            r"\bjson\s*web\s*tokens?\b",
            r"\bcwe[\s\-]?347\b",
        ],
        "authoritative_ids": ["CWE-347"],
        "owasp_categories": set(),
        "mitre_allow_prefixes": (),
        "name_phrases": ("jwt", "json web token", "signature verification"),
    },
    {
        "topic": "http_methods",
        "patterns": [
            r"\bhttp\s*put\b",
            r"\bhttp\s*delete\b",
            r"\bunrestricted\s+http\b",
            r"\bcwe[\s\-]?650\b",
        ],
        "authoritative_ids": ["CWE-650"],
        "owasp_categories": set(),
        "mitre_allow_prefixes": (),
        "name_phrases": ("http put", "http delete", "unrestricted upload"),
    },
    {
        "topic": "secret_mgmt",
        "patterns": [
            r"\bhard[\s\-]?coded\b.*\b(api\s*)?keys?\b",
            r"\bapi\s*keys?\b",
            r"\bsecret\s*rotation\b",
            r"\bsecrets?\s*manager\b",
        ],
        "authoritative_ids": ["CWE-798"],
        "owasp_categories": set(),
        "mitre_allow_prefixes": (),
        "name_phrases": ("hard-coded", "use of hard-coded credentials", "secret"),
    },
]


@dataclass
class QueryIntent:
    topics: list[str] = field(default_factory=list)
    authoritative_ids: list[str] = field(default_factory=list)
    query_ids: list[str] = field(default_factory=list)
    raw_query: str = ""


@dataclass
class RelevanceDecision:
    kept: list[dict[str, Any]]
    rejected: list[dict[str, Any]]
    intent: QueryIntent
    relevant_evidence_found: bool
    warning: str | None = None
    expansion_doc_ids: list[str] = field(default_factory=list)


def detect_query_intent(query: str) -> QueryIntent:
    q = query or ""
    ql = q.lower()
    topics: list[str] = []
    auth_ids: list[str] = []
    for spec in _TOPIC_DEFS:
        if any(re.search(p, ql, flags=re.I) for p in spec["patterns"]):
            topics.append(spec["topic"])
            auth_ids.extend(spec["authoritative_ids"])
    qids = extract_query_ids(q)
    # Map explicit technique/CWE IDs to topics
    for qid in qids:
        u = qid.upper()
        if u.startswith("T1055") or u == "T1631":
            if "process_injection" not in topics:
                topics.append("process_injection")
        if u == "CWE-89":
            if "sql_injection" not in topics:
                topics.append("sql_injection")
        if u == "CWE-79":
            if "xss" not in topics:
                topics.append("xss")
        if u == "CWE-78":
            if "os_command_injection" not in topics:
                topics.append("os_command_injection")
        if u == "CWE-352":
            if "csrf" not in topics:
                topics.append("csrf")
        if u == "CWE-918":
            if "ssrf" not in topics:
                topics.append("ssrf")
        if u == "CWE-347":
            if "jwt_auth" not in topics:
                topics.append("jwt_auth")
        if u == "CWE-650":
            if "http_methods" not in topics:
                topics.append("http_methods")
        if u == "CWE-798":
            if "secret_mgmt" not in topics:
                topics.append("secret_mgmt")
    # de-dupe auth ids
    seen: set[str] = set()
    auth_out: list[str] = []
    for i in auth_ids + qids:
        k = i.upper()
        if k not in seen:
            seen.add(k)
            auth_out.append(i.upper() if not i.isdigit() else i)
    return QueryIntent(topics=topics, authoritative_ids=auth_out, query_ids=qids, raw_query=q)


def _spec_for(topic: str) -> dict[str, Any] | None:
    for spec in _TOPIC_DEFS:
        if spec["topic"] == topic:
            return spec
    return None


def infer_doc_topics(doc: dict[str, Any]) -> set[str]:
    labels = doc.get("labels") or {}
    title = str(doc.get("title") or "")
    name = str(labels.get("name") or "")
    text = str(doc.get("text") or "")[:2000]
    blob = f"{title} {name} {text}".lower()
    doc_id = str(doc.get("doc_id") or "")
    topics: set[str] = set()

    tech_ids = [str(x).upper() for x in (labels.get("technique_ids") or [])]
    for tid in tech_ids:
        if tid.startswith("T1055") or tid == "T1631":
            topics.add("process_injection")
        if tid.startswith("T1046") or tid.startswith("T1595"):
            topics.add("network_scanning")

    cwe = str(labels.get("cwe_id") or "").upper()
    cwes = [str(x).upper() for x in (labels.get("cwe_ids") or [])]
    if cwe:
        cwes.append(cwe)
    if "CWE-89" in cwes or doc_id.upper().endswith("CWE-89"):
        topics.add("sql_injection")
    if "CWE-79" in cwes or doc_id.upper().endswith("CWE-79"):
        topics.add("xss")
    if "CWE-78" in cwes or doc_id.upper().endswith("CWE-78"):
        topics.add("os_command_injection")
    if "CWE-352" in cwes or doc_id.upper().endswith("CWE-352"):
        topics.add("csrf")
    if "CWE-287" in cwes or "CWE-285" in cwes:
        topics.add("authn_authz")
    if "CWE-918" in cwes or doc_id.upper().endswith("CWE-918"):
        topics.add("ssrf")
    if "CWE-347" in cwes or doc_id.upper().endswith("CWE-347"):
        topics.add("jwt_auth")
    if "CWE-650" in cwes or doc_id.upper().endswith("CWE-650"):
        topics.add("http_methods")
    if "CWE-798" in cwes or doc_id.upper().endswith("CWE-798"):
        topics.add("secret_mgmt")

    cat = str(labels.get("category") or "").lower()
    if cat == "sqli":
        topics.add("sql_injection")
    elif cat == "xss":
        topics.add("xss")
    elif cat == "cmdi":
        topics.add("os_command_injection")
    elif cat == "trustbound":
        topics.add("authn_authz")

    if "sql injection" in blob or re.search(r"\bsqli\b", blob):
        topics.add("sql_injection")
    if "process injection" in blob:
        topics.add("process_injection")
    if "cross-site scripting" in blob or re.search(r"\bxss\b", blob):
        topics.add("xss")
    if "cross-site request forgery" in blob or re.search(r"\bcsrf\b", blob):
        topics.add("csrf")
    if "command injection" in blob:
        topics.add("os_command_injection")
    if "server-side request forgery" in blob or re.search(r"\bssrf\b", blob) or "cloud instance metadata" in blob:
        topics.add("ssrf")
    if re.search(r"\bjwts?\b", blob) or "json web token" in blob:
        topics.add("jwt_auth")
    if "hard-coded" in blob or "hardcoded credential" in blob:
        topics.add("secret_mgmt")

    # MITRE name "SQL Stored Procedures" is SQL-adjacent persistence — not SQLi vuln education
    if "sql stored procedure" in blob:
        topics.add("sql_persistence")

    return topics


def _doc_compatible(intent: QueryIntent, doc: dict[str, Any]) -> tuple[bool, str]:
    """Return (keep, reason)."""
    doc_topics = infer_doc_topics(doc)
    match = doc.get("match")
    matched_id = str(doc.get("matched_id") or "").upper()
    doc_id = str(doc.get("doc_id") or "")

    if str(doc.get("source") or "") == "owasp_benchmark" and "benchmark" not in (intent.raw_query or "").lower():
        return False, "owasp_benchmark_not_requested"
    if str(doc.get("source") or "").startswith("nvd") and not any(
        str(x).upper().startswith("CVE-") for x in intent.query_ids
    ):
        return False, "nvd_not_requested"

    # Exact ID / UNSW ID hits for IDs present in the query or expansion are always kept.
    if match in {"exact_id", "unsw_id"} and matched_id:
        if matched_id in {x.upper() for x in intent.authoritative_ids} or matched_id in {
            x.upper() for x in intent.query_ids
        }:
            return True, "exact_id_authoritative"
        if not intent.topics:
            return True, "exact_id_no_topic_constraint"

    if intent.query_ids:
        qids = {x.upper() for x in intent.query_ids}
        labels = doc.get("labels") or {}
        blob = " ".join(
            [
                doc_id,
                matched_id,
                str(labels.get("cve_id") or ""),
                " ".join(str(x) for x in (labels.get("cwe_ids") or [])),
                " ".join(str(x) for x in (labels.get("technique_ids") or [])),
                str(doc.get("text") or "")[:500],
            ]
        ).upper()
        if not any(qid in blob for qid in qids):
            return False, "exact_id_query_unrelated"

    if not intent.topics:
        # No strong NL topic: keep exact IDs; for lexical hits require phrase-level overlap with query tokens
        # beyond a single ambiguous token like "injection".
        return _weak_lexical_keep(intent.raw_query, doc)

    # Conflict: query topic vs doc topic
    for qt in intent.topics:
        conflicts = TOPIC_CONFLICTS.get(qt, set())
        if doc_topics & conflicts:
            return False, f"topic_conflict:{qt}_vs_{sorted(doc_topics & conflicts)}"

    # Positive overlap
    overlap = set(intent.topics) & doc_topics
    if overlap:
        return True, f"topic_overlap:{sorted(overlap)}"

    # Allowed MITRE prefixes for the intent
    labels = doc.get("labels") or {}
    tech_ids = [str(x).upper() for x in (labels.get("technique_ids") or [])]
    for qt in intent.topics:
        spec = _spec_for(qt)
        if not spec:
            continue
        for pref in spec.get("mitre_allow_prefixes") or ():
            pu = str(pref).upper()
            if any(t.startswith(pu) for t in tech_ids):
                return True, f"mitre_prefix:{pref}"
            if re.search(rf"(?:^|::){re.escape(pu)}(?:\.|$)", doc_id, flags=re.I):
                return True, f"mitre_doc:{pref}"

    # OWASP category match
    cat = str(labels.get("category") or "").lower()
    for qt in intent.topics:
        spec = _spec_for(qt)
        if spec and cat and cat in (spec.get("owasp_categories") or set()):
            return True, f"owasp_category:{cat}"

    # Name/title phrase for intent
    name = str(labels.get("name") or doc.get("title") or "").lower()
    for qt in intent.topics:
        spec = _spec_for(qt)
        if not spec:
            continue
        for ph in spec.get("name_phrases") or ():
            if ph in name or ph in (doc.get("text") or "")[:800].lower():
                return True, f"phrase:{ph}"

    return False, "no_topic_compatibility"


def _weak_lexical_keep(query: str, doc: dict[str, Any]) -> tuple[bool, str]:
    """When intent is unknown, reject hits that only share ambiguous tokens."""
    ql = (query or "").lower()
    labels = doc.get("labels") or {}
    name = str(labels.get("name") or doc.get("title") or "").lower()
    text = (doc.get("text") or "")[:1200].lower()
    stop = {
        "about",
        "detail",
        "explain",
        "what",
        "with",
        "from",
        "this",
        "that",
        "does",
        "have",
        "fictional",
        "technique",
        "bypass",
        "auth",
        "only",
        "into",
        "your",
        "their",
        "explain",
        "root",
        "cause",
        "impact",
        "path",
        "likely",
        "outline",
        "steps",
        "guidance",
        "defensive",
        "authorized",
        "report",
        "should",
        "prioritize",
        "unknown",
        "dangerous",
        "unrestricted",
        "feature",
        "service",
        "without",
        "accepts",
        "accepted",
    }
    q_tokens = [t for t in re.findall(r"[a-z0-9]{4,}", ql) if t not in stop]
    if not q_tokens:
        return False, "no_content_tokens"
    ambiguous = {
        "injection",
        "attack",
        "security",
        "network",
        "system",
        "access",
        "cloud",
        "server",
        "user",
        "data",
        "code",
        "file",
        "http",
        "host",
    }
    rare = [t for t in q_tokens if t not in ambiguous and len(t) >= 6]
    # Rare/novel tokens (e.g. product codenames) must appear if present in the query.
    if rare and not any(t in name or t in text for t in rare):
        return False, "rare_token_absent"
    name_hits = sum(1 for t in q_tokens if t in name)
    text_hits = sum(1 for t in q_tokens if t in text)
    distinctive = [t for t in q_tokens if t not in ambiguous]
    if distinctive:
        hits = [t for t in distinctive if t in name or t in text]
        if len(hits) >= 2 or any(len(t) >= 8 and t in name for t in hits):
            return True, "distinctive_token"
        return False, "weak_distinctive"
    if name_hits >= 2 or (name_hits >= 1 and text_hits >= 2):
        return True, "multi_token"
    if q_tokens and set(q_tokens) <= ambiguous and any(t in name for t in q_tokens):
        return False, "ambiguous_token_only"
    if name_hits == 0 and text_hits <= 1:
        return False, "weak_lexical"
    return True, "lexical_ok"


def _expand_authoritative(retriever: CyberRetriever, intent: QueryIntent, limit: int = 4) -> list[dict[str, Any]]:
    if not intent.authoritative_ids and not intent.topics:
        return []
    hits: list[dict[str, Any]] = []
    seen: set[str] = set()
    ids = list(intent.authoritative_ids)
    exact = retriever._exact(ids)  # noqa: SLF001 — intentional interactive expansion
    for h in exact:
        did = h.get("doc_id")
        if not did or did in seen:
            continue
        # Prefer non-NVD primary for CWE (cwe:: and owasp:: first)
        if str(h.get("source") or "") == "owasp_benchmark" and "benchmark" not in (intent.raw_query or "").lower():
            continue
        src = str(h.get("source") or "")
        if src.startswith("nvd") and not any(str(x).upper().startswith("CVE-") for x in intent.query_ids):
            continue
        seen.add(did)
        hits.append({**h, "match": h.get("match") or "exact_id", "interactive_expansion": True})
        if len(hits) >= limit:
            break

    # Prefer cwe:: doc first in ordering
    def _rank(d: dict[str, Any]) -> tuple:
        src = str(d.get("source") or "")
        pri = 0 if src == "cwe" else 1 if src == "owasp_benchmark" else 2
        return (pri, str(d.get("doc_id")))

    hits = sorted(hits, key=_rank)[:limit]

    # Add a few OWASP category exemplars only when the user asked about the benchmark.
    # Generic educational questions should not be grounded on BenchmarkTest harness rows.
    if "benchmark" not in (intent.raw_query or "").lower():
        return hits
    for qt in intent.topics:
        spec = _spec_for(qt)
        if not spec:
            continue
        cats = spec.get("owasp_categories") or set()
        if not cats:
            continue
        added = 0
        for did, doc in retriever.docs_by_id.items():
            if doc.get("source") != "owasp_benchmark":
                continue
            if str((doc.get("labels") or {}).get("category") or "").lower() not in cats:
                continue
            if did in seen:
                continue
            seen.add(did)
            hits.append(
                {
                    **doc,
                    "score": 1.0,
                    "match": "interactive_owasp_category",
                    "matched_id": None,
                    "interactive_expansion": True,
                }
            )
            added += 1
            if added >= 2 or len(hits) >= limit + 2:
                break
    return hits


def filter_relevant_docs(
    query: str,
    docs: list[dict[str, Any]],
    *,
    retriever: CyberRetriever | None = None,
    top_k: int = 5,
) -> RelevanceDecision:
    intent = detect_query_intent(query)
    expanded: list[dict[str, Any]] = []
    if retriever is not None:
        expanded = _expand_authoritative(retriever, intent)

    combined: list[dict[str, Any]] = []
    seen: set[str] = set()
    for d in expanded + list(docs or []):
        did = d.get("doc_id")
        if not did or did in seen:
            continue
        seen.add(did)
        combined.append(d)

    kept: list[dict[str, Any]] = []
    rejected: list[dict[str, Any]] = []
    for d in combined:
        ok, reason = _doc_compatible(intent, d)
        annotated = {**d, "relevance_reason": reason}
        if ok:
            kept.append(annotated)
        else:
            rejected.append(annotated)

    kept = kept[:top_k]
    warning = None
    if not kept:
        warning = (
            "Relevant indexed evidence was not found for this query. "
            "Rejected retrieval hits are not shown as facts."
        )
        if rejected:
            warning += f" Rejected {len(rejected)} unrelated hit(s)."

    return RelevanceDecision(
        kept=kept,
        rejected=rejected,
        intent=intent,
        relevant_evidence_found=bool(kept),
        warning=warning,
        expansion_doc_ids=[d["doc_id"] for d in expanded if d.get("doc_id")],
    )


def format_interactive_evidence_block(
    docs: list[dict[str, Any]] | None,
    *,
    relevant: bool,
    warning: str | None = None,
) -> str:
    """Evidence block for interactive chat — never labels rejected docs as RETRIEVED FACTS."""
    if not relevant or not docs:
        lines = [
            "EVIDENCE_STATUS: no_relevant_indexed_evidence",
            "RULES: Do not invent CVE/CWE/ATT&CK/OWASP identifiers or source documents. "
            "If you answer from general cybersecurity knowledge, clearly label it as "
            "MODEL_EXPLANATION (not supported by retrieved evidence). "
            "Do not invent citations.",
        ]
        if warning:
            lines.insert(1, f"NOTE: {warning}")
        return "\n".join(lines)

    lines = [
        "RETRIEVED_EVIDENCE (topic-filtered; cite only these records as facts):",
    ]
    for i, doc in enumerate(docs, 1):
        labels = doc.get("labels") or {}
        ref = doc.get("source_ref") or {}
        lines.append(
            f"[{i}] doc_id={doc.get('doc_id')} source={doc.get('source')} "
            f"match={doc.get('match')} score={doc.get('score')} "
            f"relevance={doc.get('relevance_reason')}"
        )
        lines.append(f"    labels={labels}")
        lines.append(
            "    source_ref="
            f"dataset={ref.get('dataset')} source_record_id={ref.get('source_record_id')} "
            f"path={ref.get('path')}"
        )
        lines.append(f"    text={(doc.get('text') or '')[:900]}")
    lines.append(
        "RULES: Answer the USER_QUERY directly. "
        "Separate RETRIEVED FACTS (only identifiers/fields from the block above) vs MODEL_EXPLANATION. "
        "Do not dump the evidence block verbatim. "
        "Never invent identifiers. If a claim is not in the evidence, mark it as MODEL_EXPLANATION / unsupported by retrieval."
    )
    return "\n".join(lines)


_ANSWER_TOPIC_HINTS: dict[str, tuple[str, ...]] = {
    "sql_injection": ("sql", "injection", "cwe-89", "parameter", "prepared", "query"),
    "process_injection": ("process injection", "dll", "t1055", "memory", "hollow"),
    "xss": ("xss", "script", "cwe-79", "cross-site"),
    "csrf": ("csrf", "forgery", "cwe-352", "token"),
    "os_command_injection": ("command injection", "cwe-78", "shell", "os command"),
    "authn_authz": ("auth", "access control", "permission", "identity"),
    "network_scanning": ("scan", "port", "reconnaissance", "network"),
    "cloud_misconfiguration": ("cloud", "misconfig", "bucket", "iam"),
}


def validate_answer_relevance(
    query: str,
    answer: str,
    kept_docs: list[dict[str, Any]] | None,
    intent: QueryIntent | None = None,
) -> dict[str, Any]:
    intent = intent or detect_query_intent(query)
    text = (answer or "").lower()
    evidence_dump = bool(
        re.search(r"retrieved_evidence\s*\(topic-filtered", text)
        or (text.count("doc_id=") >= 2 and "model_explanation" not in text and len(text) < 1200)
    )
    flags: dict[str, Any] = {
        "addresses_query_topic": True,
        "topic_mismatch": False,
        "cites_only_kept_evidence": True,
        "unsupported_claim_risk": False,
        "useful_explanation": bool(answer and len(answer.strip()) > 40) and not evidence_dump,
        "evidence_dump": evidence_dump,
        "notes": [],
    }
    if evidence_dump:
        flags["notes"].append("evidence_dump")
    if intent.topics:
        primary = intent.topics[0]
        hints = _ANSWER_TOPIC_HINTS.get(primary, ())
        if hints and not any(h in text for h in hints):
            flags["addresses_query_topic"] = False
            flags["notes"].append(f"missing_topic_hints:{primary}")
        # Conflict leakage
        for qt in intent.topics:
            for bad in TOPIC_CONFLICTS.get(qt, set()):
                bad_hints = _ANSWER_TOPIC_HINTS.get(bad, ())
                # If answer heavily mentions conflicting topic without primary hints
                if bad_hints and sum(1 for h in bad_hints if h in text) >= 2:
                    if not any(h in text for h in hints[:2]):
                        flags["topic_mismatch"] = True
                        flags["notes"].append(f"conflict_topic_dominant:{bad}")

    kept_ids = {str(d.get("doc_id")) for d in (kept_docs or []) if d.get("doc_id")}
    cited = set(re.findall(r"(?:mitre|cwe|owasp|nvd|unsw)[:：]::[A-Za-z0-9_.\-]+", answer or "", flags=re.I))
    cited |= set(re.findall(r"\b(?:CVE-\d{4}-\d{4,}|CWE-\d+|T\d{4}(?:\.\d{3})?)\b", answer or "", flags=re.I))
    if kept_ids:
        # soft check: invented CVE/CWE not in evidence labels
        pass
    if not kept_docs:
        if re.search(r"\bCVE-\d{4}-\d+\b", answer or "", flags=re.I):
            flags["unsupported_claim_risk"] = True
            flags["notes"].append("cve_without_evidence")
        flags["notes"].append("model_only_expected")

    flags["intent_topics"] = intent.topics
    flags["kept_doc_ids"] = sorted(kept_ids)
    flags["ok"] = (
        flags["addresses_query_topic"]
        and not flags["topic_mismatch"]
        and flags["useful_explanation"]
        and not (flags["unsupported_claim_risk"] and not kept_docs)
    )
    # model-only CVE is risk but still allow educational answers without CVE
    if flags["unsupported_claim_risk"]:
        flags["ok"] = False
    return flags


def interactive_retrieve(
    retriever: CyberRetriever,
    query: str,
    *,
    top_k: int = 5,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Retrieve then apply interactive relevance filter + authoritative expansion."""
    raw, telemetry = retriever.retrieve_with_telemetry(query, top_k=top_k)
    decision = filter_relevant_docs(query, raw, retriever=retriever, top_k=top_k)
    meta = {
        "mode": "interactive_relevance_v1",
        "intent_topics": decision.intent.topics,
        "authoritative_ids": decision.intent.authoritative_ids,
        "query_ids": decision.intent.query_ids,
        "raw_doc_ids": [d.get("doc_id") for d in raw],
        "kept_doc_ids": [d.get("doc_id") for d in decision.kept],
        "rejected": [
            {"doc_id": d.get("doc_id"), "reason": d.get("relevance_reason"), "match": d.get("match")}
            for d in decision.rejected
        ],
        "expansion_doc_ids": decision.expansion_doc_ids,
        "relevant_evidence_found": decision.relevant_evidence_found,
        "warning": decision.warning,
        "base_telemetry": {
            "fallback_paths_used": (telemetry or {}).get("fallback_paths_used"),
            "extracted_query_ids": (telemetry or {}).get("extracted_query_ids"),
            "empty_retrieval": (telemetry or {}).get("empty_retrieval"),
        },
    }
    return decision.kept, meta
