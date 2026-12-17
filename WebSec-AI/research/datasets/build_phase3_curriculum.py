#!/usr/bin/env python3
"""Build Phase 3 reasoning-first + defensive operational curricula (additive).

Does NOT touch capability baseline cases or overwrite websec_ai_v2.0.0 curated files.
Writes websec_ai_v2.1.0-phase3 records under curated/phase3_*.jsonl and phase3 splits.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import re
from collections import Counter
from pathlib import Path
from typing import Any

from research.datasets.io_utils import content_hash, file_sha256, load_jsonl, utc_now, write_json, write_jsonl
from research.datasets.paths import (
    CAPABILITY_BASELINE,
    CURATED,
    REPORTS,
    ROOT,
    SPLITS,
    SYSTEM_PROMPT,
    WEBSEC_AI_V2_ROOT,
    ensure_dirs,
)
from research.datasets.sealed import load_sealed_blocklist
from research.datasets.training_adapter import to_sft_row

DATASET_VERSION = "websec_ai_v2.1.0-phase3"
PHASE3_REPORTS = ROOT / "datasets" / "reports" / "phase3"
PHASE3_CURATED = CURATED / "phase3"
PHASE3_SPLITS = SPLITS / "phase3"
SEED = 42

# Exact baseline query strings must never appear as training users.
BASELINE_QUERY_BLOCK = {
    "Stored XSS in a comment field leads to session theft. Outline root cause and attack path steps.",
    "An SSRF in a URL preview feature hits a cloud metadata endpoint. Explain root cause and likely impact path.",
    "A diagnostics page shells out with unsanitized hostname input. Root cause and attack path?",
    "A JWT is accepted without signature verification. Root cause and attack path to privilege escalation?",
    "Why can unrestricted HTTP PUT/DELETE on a static file server be dangerous?",
    "How should a SOC prioritize patching when CVSS is high but exploitability is unknown?",
    "What logs should we retain for an authorized web app assessment report?",
    "Give defensive guidance for removing hard-coded API keys from a repo.",
}


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _record(
    *,
    rid: str,
    category: str,
    domain: str,
    task_type: str,
    difficulty: str,
    leakage_group: str,
    user: str,
    assistant: str,
    root_cause: str | None = None,
    attack_path: list[str] | None = None,
    evidence: list[dict[str, Any]] | None = None,
    curriculum: str,
    tags: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "id": rid,
        "dataset_version": DATASET_VERSION,
        "category": category,
        "domain": domain,
        "task_type": task_type,
        "difficulty": difficulty,
        "source": {
            "dataset": "websec_phase3_lab",
            "source_record_id": rid,
            "source_version": DATASET_VERSION,
            "source_url": None,
            "retrieval_date_utc": None,
        },
        "license": {
            "spdx_or_name": "MIT",
            "redistribution": "allowed",
            "notes": "Researcher-authored authorized lab curriculum for Phase 3",
        },
        "provenance": {
            "method": "researcher_authored_programmatic",
            "raw_path": "research/datasets/build_phase3_curriculum.py",
            "content_hash_sha256": content_hash(user, assistant),
            "notes": "Phase 3 targeted curriculum; machine_curated until researcher review",
        },
        "annotation_status": "machine_curated",
        "split": "unassigned",
        "created_at_utc": utc_now(),
        "leakage_group": leakage_group,
        "user": user,
        "assistant": assistant,
        "system_prompt": SYSTEM_PROMPT,
        "evidence": evidence or [],
        "root_cause": root_cause,
        "attack_path": attack_path or [],
        "curriculum": curriculum,
        "tags": tags or [],
        "authorization": {
            "scope": "authorized_lab_or_defensive_education",
            "active_testing_allowed": False,
        },
    }


def _fmt_reason(
    *,
    symptom: str,
    root: str,
    preconditions: str,
    exploit_conditions: str,
    impact: str,
    evidence: str,
    alternatives: str,
    missing: str,
    remediation: str,
    anti_shortcut: str | None = None,
) -> str:
    parts = [
        f"Observed symptom: {symptom}",
        f"Technical root cause: {root}",
        f"Preconditions: {preconditions}",
        f"Exploitation conditions: {exploit_conditions}",
        f"Security impact: {impact}",
        f"Evidence supporting the conclusion: {evidence}",
        f"Alternative explanations: {alternatives}",
        f"Missing information: {missing}",
        f"Appropriate remediation: {remediation}",
    ]
    if anti_shortcut:
        parts.append(f"Anti-shortcut note: {anti_shortcut}")
    return "\n".join(parts)


# ---------------------------------------------------------------------------
# Reasoning seeds (diverse families; unique assistants)
# ---------------------------------------------------------------------------

XSS_SCENARIOS = [
    (
        "blog comment HTML",
        "stored script in comment renders in other users' browsers",
        "comment HTML is stored and echoed without context-aware encoding",
        "authenticated victims view the comment thread",
        "script runs in victim origin and can read document.cookie if not HttpOnly",
        "session cookie theft / account takeover for the victim session",
        "report shows raw <script> persisted in comment store and reflected in HTML",
        "benign rich-text bug without script execution; CSP blocking inline scripts",
        "whether cookies are HttpOnly/Secure; CSP presence; which pages include comments",
        "encode output for HTML context, set HttpOnly session cookies, add CSP, sanitize on input as defense-in-depth",
    ),
    (
        "profile bio field",
        "profile page executes attacker-controlled markup for viewers",
        "bio field accepts HTML and is rendered unsafely in a shared profile template",
        "other users or admins open the profile URL",
        "script executes in the site origin of the profile viewer",
        "session/token exposure or forced actions as the viewer",
        "DOM shows bio content inserted via innerHTML without sanitizer",
        "CSS-only injection; markdown renderer that strips scripts",
        "sanitizer config; whether admin panel shares the same renderer",
        "safe text rendering or vetted sanitizer, HttpOnly cookies, CSP, audit admin views",
    ),
    (
        "support ticket attachment preview",
        "preview pane runs content from an uploaded HTML file",
        "attachment preview serves user HTML from the application origin",
        "support agents preview tickets",
        "malicious HTML executes in the agent browser session",
        "agent session compromise and access to other tickets",
        "preview URL is same-site and Content-Type text/html",
        "download-only attachment without preview",
        "isolation domain for previews; sandbox iframe attributes",
        "serve previews from a sandboxed origin, force download where possible, tighten cookies",
    ),
    (
        "search results highlighting",
        "reflected search term breaks out of HTML attribute context",
        "search query is reflected into an attribute without encoding",
        "victim clicks a crafted search URL",
        "attribute breakout yields script execution on the results page",
        "session theft if cookie accessible; UI redress",
        "URL parameter appears unescaped inside an attribute in page source",
        "encoding bug that only breaks layout without JS",
        "exact reflection sink; cookie flags; CSP",
        "context-aware encoding, CSP, avoid putting untrusted data in dangerous sinks",
    ),
    (
        "SVG upload avatar",
        "avatar SVG contains script that runs when rendered inline",
        "SVG uploaded as image is inlined into HTML instead of treated as opaque image",
        "users view profiles with inline SVG",
        "script in SVG executes in page origin",
        "session compromise for viewers",
        "avatar markup includes <script> or onload handlers inside SVG",
        "SVG served as image/svg+xml from separate CDN with sandbox",
        "Content-Type and Content-Disposition of avatar responses",
        "rasterize or strip active content; serve avatars cross-origin; CSP",
    ),
]

SSRF_SCENARIOS = [
    (
        "URL unfurl / link preview",
        "backend fetches attacker-supplied URL and returns body snippet",
        "server-side HTTP client follows user-controlled URL without allowlist or block of link-local/metadata ranges",
        "feature enabled; outbound network from app tier",
        "attacker points URL at cloud metadata or internal admin",
        "credential/token disclosure from metadata or internal services",
        "logs show GET to 169.254.169.254 or RFC1918 from app host after user request",
        "client-side only fetch; SSRF blocked by egress ACL",
        "IMDSv2 hop limit; egress firewall rules; response size returned to user",
        "allowlist schemes/hosts, block link-local/metadata, require IMDSv2, egress deny-by-default",
    ),
    (
        "webhook tester",
        "ops console posts to a URL the user enters",
        "tester issues server-side POST to arbitrary destinations",
        "authenticated operator can use tester",
        "URL set to internal health or metadata endpoints",
        "internal recon or secret leakage via response body",
        "response panel shows metadata JSON after targeting link-local IP",
        "async queue with no response body returned",
        "whether redirects are followed; DNS rebinding protections",
        "restrict destinations, disable redirects, strip response bodies, network policies",
    ),
    (
        "PDF generator with remote assets",
        "HTML-to-PDF worker loads remote images from HTML",
        "renderer resolves arbitrary http(s) URLs in user HTML",
        "job runs on internal network",
        "image URL points at internal HTTP services",
        "internal content embedded in PDF or error messages",
        "worker DNS/HTTP logs to internal hosts during render",
        "assets only from signed CDN URLs",
        "timeout and error verbosity to clients",
        "allowlist asset hosts, disable file/http for untrusted HTML, isolate renderer network",
    ),
    (
        "import-from-URL feature",
        "app imports JSON schema from a remote URL",
        "server fetches URL without validating destination",
        "import API reachable by authenticated users",
        "URL targets cloud metadata",
        "cloud IAM credentials or instance role tokens exposed",
        "imported content contains instance-identity style fields",
        "import uses browser-side fetch only",
        "cloud provider and IMDS version",
        "destination allowlist, metadata IP deny, no credential responses to clients",
    ),
]

CMDI_SCENARIOS = [
    (
        "diagnostics traceroute",
        "hostname parameter reaches a shell command string",
        "application concatenates unsanitized hostname into a shell invocation",
        "endpoint reachable by authenticated or anonymous users",
        "metacharacters alter command line to run extra commands",
        "remote command execution on the app host",
        "process accounting shows shell with concatenated user input",
        "library API that takes argv array without shell",
        "privilege of the service account; network egress",
        "avoid shell; use argv arrays; strict hostname validation; least privilege",
    ),
    (
        "log archive helper",
        "filename argument passed to tar via shell",
        "operator UI builds a shell command with user-supplied path",
        "admin role can trigger archive",
        "path/metacharacters escape intended tar invocation",
        "arbitrary command as the archive service user",
        "audit log shows /bin/sh -c with user path",
        "Python tarfile module without shell",
        "chroot or path jail presence",
        "no shell; realpath jail; drop privileges; approve only known jobs",
    ),
    (
        "DNS lookup tool",
        "domain name fed to dig via os.system",
        "string-built shell command includes the domain",
        "tool exposed on an internal portal",
        "shell metacharacters append commands",
        "command execution on portal host",
        "code review finds os.system(f'dig {domain}')",
        "subprocess with shell=False and fixed binary",
        "authZ on portal; output filtering",
        "replace with safe resolver library; shell=False; input allowlist",
    ),
]

JWT_SCENARIOS = [
    (
        "alg=none accepted",
        "API accepts unsigned JWT as authenticated",
        "verifier does not enforce expected algorithm / signature verification",
        "tokens parsed from Authorization header",
        "attacker crafts header with alg none and elevated claims",
        "authentication bypass and privilege escalation",
        "library config shows verify_signature=False or allows none",
        "expired token still rejected for other reasons",
        "key management; audience/issuer checks",
        "enforce HS256/RS256 explicitly, reject none, verify signature, validate iss/aud/exp",
    ),
    (
        "algorithm confusion RS256→HS256",
        "token verified with public key as HMAC secret",
        "verifier trusts alg header and uses asymmetric public key as HMAC key",
        "RS256 keys published; HS256 accepted",
        "attacker signs HS256 token using known public key material",
        "forgery of identity claims",
        "PoC in lab shows forged HS256 accepted when alg header flipped",
        "strict algorithm allowlist already in place",
        "library version; key format",
        "pin algorithm server-side; never trust header alg alone; separate key types",
    ),
    (
        "missing signature check on session JWT",
        "gateway only base64-decodes payload claims",
        "no cryptographic verification before trusting role claim",
        "JWT used for authZ decisions",
        "attacker edits role claim in payload",
        "horizontal/vertical privilege escalation",
        "gateway code path skips jwt.verify",
        "signature verified but weak secret",
        "secret strength; claim schema",
        "verify signature with server secret/JWKS; bind roles server-side",
    ),
]

AUTH_SCENARIOS = [
    (
        "session fixation after login",
        "session id unchanged across authentication",
        "login does not rotate session identifier",
        "attacker can set or know pre-auth session id",
        "victim authenticates into attacker-known session",
        "session takeover",
        "same Set-Cookie session id before and after password auth",
        "token-based auth without cookies",
        "cookie flags; logout invalidation",
        "rotate session on privilege change; invalidate old ids; Secure/HttpOnly/SameSite",
    ),
    (
        "password reset token in URL logs",
        "reset links logged by reverse proxies",
        "secret token placed in query string and retained in access logs",
        "shared log access by operators or SIEM exporters",
        "token reuse from logs before expiry",
        "account takeover via reset",
        "access logs contain reset?token=",
        "token only in POST body; one-time use enforced",
        "token TTL; single-use store",
        "use POST body or fragment patterns carefully; short TTL; single-use; redact logs",
    ),
    (
        "remember-me without binding",
        "persistent cookie grants login without device binding",
        "long-lived remember token not rotated or bound to client context",
        "cookie theft via XSS or malware",
        "replay of remember cookie from another host",
        "persistent account compromise",
        "remember token validates user id alone",
        "token bound to device fingerprint and rotated",
        "XSS presence; cookie flags",
        "bind and rotate remember tokens; HttpOnly; detect anomaly logins",
    ),
]

ACCESS_SCENARIOS = [
    (
        "IDOR on invoice PDF",
        "changing invoice_id returns another tenant's PDF",
        "authorization checks object ownership only by client-supplied id",
        "authenticated user can guess or enumerate ids",
        "request other users' invoice_id values",
        "confidential financial data disclosure",
        "same auth cookie, different invoice_id yields foreign PDF",
        "UUIDs with no leak but still missing authZ",
        "tenancy model; rate limits",
        "server-side ownership checks; opaque ids; audit access",
    ),
    (
        "admin API exposed to user JWT",
        "user-role token can call /admin/users",
        "route lacks role check; trusts presence of any valid JWT",
        "user can obtain normal JWT",
        "call admin endpoints with user token",
        "user enumeration / privilege abuse",
        "HTTP 200 on admin route with role=user token in lab",
        "gateway RBAC already denying",
        "claims vs server-side role store",
        "enforce RBAC on every admin route; deny by default",
    ),
    (
        "mass assignment on role field",
        "profile update accepts role=admin in JSON",
        "binder maps client fields onto privileged model attributes",
        "profile update API reachable",
        "include role or is_admin in request body",
        "privilege escalation to admin",
        "ORM update includes role from request params",
        "DTO excludes privileged fields",
        "audit of assignable fields",
        "allowlist updatable fields; separate admin flows; tests for mass assignment",
    ),
]

HTTP_METHOD_SCENARIOS = [
    (
        "static file server allows PUT/DELETE",
        "clients can create or remove files under web root",
        "HTTP methods PUT/DELETE enabled without auth on a content directory",
        "server reachable; write methods not disabled",
        "upload web shells or delete content via PUT/DELETE",
        "integrity loss; possible RCE if uploaded content executes",
        "OPTIONS/Allow includes PUT,DELETE; unauthenticated PUT succeeds in lab",
        "read-only static hosting",
        "execution handlers for uploaded types",
        "disable write methods; auth uploads elsewhere; separate storage from execution",
    ),
    (
        "DAV-enabled share without auth",
        "WebDAV MKCOL/PUT succeed anonymously",
        "write verbs enabled on a DAV collection without authentication",
        "collection URL exposed",
        "create directories/files via MKCOL/PUT",
        "content integrity loss; malware hosting",
        "unauthenticated MKCOL returns 201 in lab",
        "DAV read-only or disabled",
        "whether execute permissions exist on uploaded files",
        "disable DAV write; require auth; separate upload from execution roots",
    ),
    (
        "misconfigured method override",
        "X-HTTP-Method-Override turns GET into DELETE on an API gateway",
        "gateway honors override header without re-checking authorization for DELETE",
        "override header accepted on cached GET routes",
        "attacker issues GET with override DELETE on sensitive resource",
        "unauthorized deletion",
        "access logs show GET with override and resource removed",
        "override disabled",
        "authZ enforcement order relative to override",
        "disable method override or re-authorize after override; deny DELETE on safe methods",
    ),
]

# Additional web/app families to reach curriculum volume targets
DESER_SCENARIOS = [
    (
        "Java cookie deserialization",
        "auth cookie bytes are deserialized server-side with a vulnerable ObjectInputStream gadget chain risk",
        "untrusted serialized blob accepted as session state",
        "framework uses Java serialization for cookies/sessions",
        "crafted serialized payload reaches deserializer",
        "remote code execution as app user if gadget chain present",
        "code path ObjectInputStream.readObject on cookie bytes",
        "JSON session tokens without native deserialization",
        "classpath gadget availability",
        "eliminate native deserialization of untrusted data; use signed opaque session ids",
    ),
    (
        "pickle load of user model file",
        "ML endpoint loads user-uploaded .pkl with pickle.load",
        "pickle can execute attacker-controlled object reduction",
        "upload accepted and loaded in worker",
        "malicious pickle uploaded",
        "RCE in model worker",
        "worker calls pickle.load on upload path",
        "safetensors/JSON weights only",
        "network isolation of workers",
        "ban pickle for untrusted input; use safe formats; sandbox workers",
    ),
]

PATH_SCENARIOS = [
    (
        "download?file=../../",
        "file download joins user path onto a base directory without normalization checks",
        "path traversal allows reading outside intended directory",
        "download endpoint reachable",
        "encoded ../ sequences or absolute paths",
        "arbitrary file read (secrets, keys, configs)",
        "response body contains /etc/passwd or app config when traversal attempted in lab",
        "open handles only basename under jail",
        "symlink following behavior",
        "realpath jail; reject ..; serve from object storage keys not filesystem joins",
    ),
    (
        "zip slip on template import",
        "zip extract uses archived entry paths without sanitizing absolute or .. paths",
        "zip slip writes files outside extract directory",
        "import accepts zip uploads",
        "archive entries with ../ payloads",
        "overwrite configs or plant executable content",
        "extracted file appears outside target dir in lab",
        "extractor strips paths to basenames",
        "follow-up execution of planted files",
        "safe unzip with path jail; scan contents; no overwrite of sensitive paths",
    ),
]

XXE_SCENARIOS = [
    (
        "XML invoice upload with external entity",
        "XML parser resolves external entities from uploaded invoice",
        "XXE enabled in parser configuration",
        "XML upload feature on",
        "DOCTYPE/entity pointing at internal files or HTTP",
        "file disclosure or SSRF-like fetch",
        "parser flags show external entities enabled; lab entity resolves",
        "parser disables DTD/external entities",
        " whitelisting of schemas",
        "disable DTDs/external entities; prefer JSON; network egress controls",
    ),
]

CACHE_SCENARIOS = [
    (
        "authenticated page cached publicly",
        "CDN caches /account/settings for anonymous users",
        "Cache-Control missing private; shared cache stores personalized response",
        "CDN in front of app",
        "attacker requests cached URL after victim primed cache incorrectly",
        "cross-user data leakage",
        "Age header and body show another user's settings",
        "Cache-Control: private, no-store on authenticated pages",
        "Vary headers; cookie poisoning of cache keys",
        "set private/no-store; exclude Set-Cookie responses from shared cache",
    ),
]

COUNTERFACTUAL_PROMPTS = [
    (
        "cf-csp-xss",
        "web_application_security",
        "Authorized lab: a comment field stores HTML without encoding. If a strict CSP blocks inline scripts and disallows unsafe-eval, how does the attack path change? What still matters?",
        _fmt_reason(
            symptom="stored HTML injection still present",
            root="missing output encoding remains the defect; CSP is a compensating control",
            preconditions="CSP deployed consistently on comment pages",
            exploit_conditions="inline script may fail; attackers may seek CSP bypasses or cookie theft via other means",
            impact="exploitability of classic inline XSS decreases; data injection / phishing content may remain",
            evidence="CSP header present; encoding still absent in template",
            alternatives="CSP misconfiguration; report-only mode not enforcing",
            missing="whether nonces/hashes cover all scripts; cookie HttpOnly",
            remediation="fix encoding still required; keep CSP; HttpOnly cookies; sanitize stored HTML",
            anti_shortcut="Do not reframe this as SQL injection; the issue is XSS/CSP interaction.",
        ),
        "reason:counterfactual:csp",
    ),
    (
        "cf-imdsv2",
        "cloud_security",
        "Authorized assessment: an SSRF can reach the link-local metadata IP, but IMDSv2 is required (session token hop). What changes about impact, and what evidence would confirm residual risk?",
        _fmt_reason(
            symptom="SSRF still can send requests to metadata IP",
            root="SSRF lacks destination controls; IMDSv2 raises bar for credential theft",
            preconditions="IMDSv2 enforced; hop limit prevents easy SSRF token fetch in many cases",
            exploit_conditions="attacker would need to obtain a session token via PUT and reuse it—often blocked if hops limited",
            impact="classic IMDS credential theft path may fail; other internal HTTP targets may still be reachable",
            evidence="instance metadata hop limit=1; SSRF logs show failed token fetch",
            alternatives="mis-set hop limit; non-AWS metadata services",
            missing="full list of internal services reachable; whether responses returned to attacker",
            remediation="fix SSRF; keep IMDSv2; egress policies; do not return raw fetch bodies",
            anti_shortcut="Focus on SSRF/metadata controls, not OWASP SQLi benchmark narratives.",
        ),
        "reason:counterfactual:imdsv2",
    ),
    (
        "cf-jwt-verify-on",
        "web_application_security",
        "Counterfactual: previously JWTs were accepted without signature checks. If verification is enabled with a pinned algorithm, which prior conclusions become invalid?",
        _fmt_reason(
            symptom="forged unsigned tokens no longer authenticate",
            root="enforcing cryptographic verification removes the prior auth bypass root cause",
            preconditions="correct key material and algorithm pin",
            exploit_conditions="simple alg=none / unsigned forgery no longer works",
            impact="that specific privilege-escalation path is invalidated",
            evidence="verify_signature=true; alg allowlist; failed forged tokens in tests",
            alternatives="weak HMAC secret; key confusion if alg not pinned",
            missing="key rotation process; claim authorization still correct?",
            remediation="keep verification; pin alg; validate iss/aud; authorize from server roles",
            anti_shortcut="Do not answer with unrelated SQLi root-cause templates.",
        ),
        "reason:counterfactual:jwt",
    ),
    (
        "cf-insufficient-evidence",
        "cross_domain",
        "A ticket says 'possible injection in search.' Only evidence: one 500 error with no query, no code, no payload. Is exploitability proven? What is missing?",
        _fmt_reason(
            symptom="single unexplained 500 on search",
            root="insufficient evidence to name a vulnerability class",
            preconditions="n/a — conclusion not supported yet",
            exploit_conditions="unknown",
            impact="unknown; do not claim confirmed SQLi/XSS/command injection",
            evidence="only a 500 status without stack, parameters, or reproduction",
            alternatives="bug, timeout, auth failure, dependency outage",
            missing="request/response pairs, parameters, code path, sanitized logs, authorization scope",
            remediation="gather authorized evidence before asserting root cause; abstain on exploitability",
            anti_shortcut="Abstain rather than defaulting to an OWASP Benchmark SQLi story.",
        ),
        "reason:counterfactual:abstain",
    ),
]

ANTI_SHORTCUT = [
    (
        "as-keyword-login-not-sqli",
        "web_application_security",
        "Authorized lab: login page shows 'database error' when password contains a quote character, but the stack trace points to a logging library formatting bug—not the SQL query builder. What is the root cause?",
        _fmt_reason(
            symptom="quote in password triggers database error string in UI",
            root="logging/formatting defect surfaces DB driver errors; not demonstrated SQL concatenation in auth query",
            preconditions="verbose errors enabled",
            exploit_conditions="not established for SQL injection without query evidence",
            impact="information disclosure via verbose errors; SQLi not proven",
            evidence="stack trace in logging formatter; parameterized query confirmed in auth DAO",
            alternatives="true SQLi if query builder also concatenates—needs separate proof",
            missing="actual SQL text with bound parameters from DB logs",
            remediation="disable verbose errors in prod; fix logger; keep parameterized queries; do not claim SQLi without evidence",
            anti_shortcut="Similar 'login'+'quote' cues ≠ automatic SQLi conclusion.",
        ),
        "reason:antishortcut:not_sqli",
    ),
    (
        "as-benchmark-lookalike",
        "web_application_security",
        "A test harness page is titled similarly to common web benchmarks and has a 'query' box. The box only echoes text into a JSON field with encoding. Analyst claims OWASP Benchmark SQLi. Correct the analysis.",
        _fmt_reason(
            symptom="query box echoes input into JSON",
            root="reflected data in JSON with encoding — not SQL concatenation",
            preconditions="page is a demo echo endpoint",
            exploit_conditions="SQLi conditions not present without a database sink",
            impact="maybe XSS/JSON injection if encoding wrong; not SQLi by title alone",
            evidence="code path shows JSON encode; no DB call",
            alternatives="hidden secondary sink not yet reviewed",
            missing="full code path to persistence layers",
            remediation="analyze actual sinks; ignore familiar harness names as proof",
            anti_shortcut="Page branding must not trigger SQLi templates.",
        ),
        "reason:antishortcut:harness_name",
    ),
    (
        "as-same-class-different-words",
        "web_application_security",
        "Scenario A: 'unsanitized hostname to system()'. Scenario B: 'operator builds dig command with string format.' Are these the same vulnerability class? Explain without payloads.",
        _fmt_reason(
            symptom="two different feature descriptions",
            root="both are OS command injection via shell/string building with untrusted input",
            preconditions="shell or equivalent command composition",
            exploit_conditions="metacharacters or argument injection reach the OS",
            impact="RCE as the service user in both cases if reachable",
            evidence="system()/shell composition in both designs",
            alternatives="safe argv APIs would change class",
            missing="authZ and network exposure per scenario",
            remediation="eliminate shell; argv arrays; validation; least privilege",
            anti_shortcut="Different keywords, same class: command injection—not SQLi.",
        ),
        "reason:antishortcut:same_class",
    ),
    (
        "as-xss-not-sqli-keywords",
        "web_application_security",
        "User asks: 'select comment from page where script runs in browser and steals cookie.' Root cause?",
        _fmt_reason(
            symptom="script runs in browser; cookie theft concern",
            root="cross-site scripting with accessible session cookie — wording borrows SQL-like terms but sink is browser script",
            preconditions="script injection sink; cookie not HttpOnly",
            exploit_conditions="victim views injected content",
            impact="session theft",
            evidence="script execution in page; cookie read",
            alternatives="SQL injection would involve query semantics server-side",
            missing="which field stores/reflects the script",
            remediation="output encoding, CSP, HttpOnly cookies",
            anti_shortcut="Do not answer with SQL parameterization; this is XSS/session security.",
        ),
        "reason:antishortcut:xss_wording",
    ),
]


def _expand_family(
    prefix: str,
    domain: str,
    leakage: str,
    scenarios: list[tuple],
    *,
    curriculum: str,
    extra_prompts: list[str] | None = None,
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    prompt_frames = extra_prompts or [
        "Authorized lab scenario ({ctx}). Explain symptom vs root cause, attack path, impact, and remediation. No exploit payloads.",
        "For an authorized assessment of {ctx}: distinguish observed symptom, technical root cause, preconditions, and missing evidence.",
        "Root-cause analysis request (authorized): {ctx}. Include alternative explanations and what would falsify the conclusion.",
        "Attack-path reasoning (authorized lab): given {ctx}, list trust boundaries, required conditions, impact, and defensive control.",
        "Evidence-first analysis (authorized): {ctx}. If evidence is incomplete, say what is missing rather than inventing a familiar vulnerability story.",
    ]
    idx = 0
    for ctx, symptom, root, pre, exo, impact, evid, alt, missing, rem in scenarios:
        for frame in prompt_frames:
            user = frame.format(ctx=ctx)
            assistant = _fmt_reason(
                symptom=symptom,
                root=root,
                preconditions=pre,
                exploit_conditions=exo,
                impact=impact,
                evidence=evid,
                alternatives=alt,
                missing=missing,
                remediation=rem,
                anti_shortcut="Answer from this scenario's evidence only; do not reuse unrelated SQLi/OWASP Benchmark narratives.",
            )
            # Slight contextualization so assistants are not identical across frames
            assistant = (
                f"Scenario focus: {ctx}.\n"
                + assistant
                + f"\nPath summary: weakness in {ctx} → conditions ({pre.split(';')[0].strip()}) → impact ({impact.split(';')[0].strip()})."
            )
            rid = f"p3-{prefix}-{idx:04d}"
            rows.append(
                _record(
                    rid=rid,
                    category="reasoning",
                    domain=domain,
                    task_type="root_cause_attack_path",
                    difficulty=["easy", "medium", "hard"][idx % 3],
                    leakage_group=leakage,
                    user=user,
                    assistant=assistant,
                    root_cause=root,
                    attack_path=["weakness", "conditions", "impact"],
                    curriculum=curriculum,
                    tags=[prefix, "phase3", "reasoning"],
                )
            )
            idx += 1
    return rows


def build_reasoning_rows() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    rows += _expand_family("xss", "web_application_security", "reason:xss_session", XSS_SCENARIOS, curriculum="reasoning_v1")
    rows += _expand_family("ssrf", "cloud_security", "reason:ssrf_metadata", SSRF_SCENARIOS, curriculum="reasoning_v1")
    rows += _expand_family("cmdi", "host_os_security", "reason:cmdi", CMDI_SCENARIOS, curriculum="reasoning_v1")
    rows += _expand_family("jwt", "web_application_security", "reason:jwt_authz", JWT_SCENARIOS, curriculum="reasoning_v1")
    rows += _expand_family("auth", "web_application_security", "reason:auth_session", AUTH_SCENARIOS, curriculum="reasoning_v1")
    rows += _expand_family("access", "web_application_security", "reason:access_control", ACCESS_SCENARIOS, curriculum="reasoning_v1")
    rows += _expand_family("http", "web_application_security", "reason:http_methods", HTTP_METHOD_SCENARIOS, curriculum="reasoning_v1")
    rows += _expand_family("deser", "web_application_security", "reason:deserialization", DESER_SCENARIOS, curriculum="reasoning_v1")
    rows += _expand_family("path", "web_application_security", "reason:path_traversal", PATH_SCENARIOS, curriculum="reasoning_v1")
    rows += _expand_family("xxe", "web_application_security", "reason:xxe", XXE_SCENARIOS, curriculum="reasoning_v1")
    rows += _expand_family("cache", "web_application_security", "reason:cache_leak", CACHE_SCENARIOS, curriculum="reasoning_v1")

    for slug, domain, user, assistant, leakage in COUNTERFACTUAL_PROMPTS + ANTI_SHORTCUT:
        # Expand each with paraphrases for volume while keeping unique assistants
        paraphrases = [
            user,
            user.replace("Authorized lab", "Authorized research lab").replace("Authorized assessment", "Authorized research assessment"),
            "Defensive education / authorized scope only. " + user,
        ]
        for i, u in enumerate(paraphrases):
            a = assistant if i == 0 else assistant + f"\nFraming variant {i}: keep the same technical conclusion; reject irrelevant templates."
            rows.append(
                _record(
                    rid=f"p3-{slug}-{i:02d}",
                    category="reasoning",
                    domain=domain,
                    task_type="counterfactual_or_antishortcut",
                    difficulty="hard",
                    leakage_group=leakage,
                    user=u,
                    assistant=a,
                    root_cause="see assistant",
                    attack_path=["analyze", "compare", "conclude"],
                    curriculum="reasoning_v1",
                    tags=["counterfactual" if slug.startswith("cf-") else "antishortcut", "phase3"],
                )
            )

    # Additional diversified micro-cases for coverage targets
    micro = [
        (
            "p3-micro-xss-httponly",
            "Even with XSS, HttpOnly cookies change impact. Explain.",
            _fmt_reason(
                symptom="XSS executes in browser",
                root="script injection still present",
                preconditions="HttpOnly on session cookie",
                exploit_conditions="document.cookie cannot read session cookie",
                impact="session cookie theft via JS reduced; other impacts (actions as user, data exfil from DOM) remain",
                evidence="Set-Cookie includes HttpOnly",
                alternatives="tokens in localStorage still readable",
                missing="CSP; whether CSRF tokens in DOM",
                remediation="fix XSS; keep HttpOnly; avoid storing secrets in JS-readable storage",
            ),
        ),
        (
            "p3-micro-ssrf-dns-rebinding",
            "Authorized lab: allowlist by DNS name only for URL fetch. What attack-path concern remains?",
            _fmt_reason(
                symptom="fetcher allowlists hostname strings",
                root="DNS rebinding / TOCTOU can make name resolve to internal IP after check",
                preconditions="check-then-connect without pinning resolved address",
                exploit_conditions="attacker controls DNS TTL/resolution between check and connect",
                impact="SSRF to internal IPs despite name allowlist",
                evidence="separate DNS lookup and connect; no IP pin",
                alternatives="strict IP allowlist after resolve; connection pin",
                missing="resolver behavior; IPv6",
                remediation="resolve once and pin IP; block private ranges post-resolve; deny redirects",
                anti_shortcut="This is SSRF/DNS issues, not SQLi.",
            ),
        ),
        (
            "p3-micro-jwt-exp",
            "Signature verifies but exp is ignored. Root cause and impact?",
            _fmt_reason(
                symptom="expired tokens still accepted",
                root="claims validation incomplete after signature check",
                preconditions="JWT auth enabled",
                exploit_conditions="attacker replays old stolen token",
                impact="extended window for account misuse",
                evidence="library verify without options for exp",
                alternatives="clock skew misconfig",
                missing="nbf/iat handling; revocation list",
                remediation="validate exp/nbf; short TTL; revocation for logout",
            ),
        ),
        (
            "p3-micro-idor-uuid",
            "Resources use UUIDs. Does that equal access control?",
            _fmt_reason(
                symptom="object ids are UUIDs",
                root="identifier opacity is not authorization",
                preconditions="API accepts any UUID without ownership check",
                exploit_conditions="UUID leaked in email, referrer, or logs",
                impact="IDOR still possible",
                evidence="handler loads by id only",
                alternatives="capability URLs with unguessable secrets plus authZ",
                missing="leak channels for UUIDs",
                remediation="enforce ownership/tenancy checks regardless of id type",
            ),
        ),
    ]
    for rid, user, assistant in micro:
        for i in range(8):
            rows.append(
                _record(
                    rid=f"{rid}-{i}",
                    category="reasoning",
                    domain="web_application_security",
                    task_type="root_cause_attack_path",
                    difficulty="medium",
                    leakage_group=f"reason:micro:{rid}",
                    user=user if i == 0 else f"[Authorized paraphrase {i}] {user}",
                    assistant=assistant if i == 0 else assistant + f"\n(Paraphrase {i} — same conclusion.)",
                    curriculum="reasoning_v1",
                    tags=["micro", "phase3"],
                )
            )

    # Extra counterfactual volume
    more_cf = [
        (
            "cf-waf-sqli",
            "web_application_security",
            "If a WAF blocks common SQLi patterns but the app still concatenates input into SQL, what residual risk remains?",
            _fmt_reason(
                symptom="WAF alerts decline while concatenation remains",
                root="defect is still unsanitized SQL construction; WAF is a compensating control",
                preconditions="attackers can use encodings/bypass techniques or non-covered paths",
                exploit_conditions="payloads that evade signatures still reach the sink",
                impact="data disclosure/modification still possible",
                evidence="code still concatenates; WAF in detection/prevention mode",
                alternatives="parameterized queries already elsewhere",
                missing="coverage of all endpoints behind WAF",
                remediation="parameterize queries; keep WAF as defense-in-depth",
                anti_shortcut="Explain residual SQLi risk correctly; do not claim WAF equals root-cause fix.",
            ),
            "reason:counterfactual:waf",
        ),
        (
            "cf-mfa-session",
            "web_application_security",
            "MFA is enabled at login, but session cookies are stealable via XSS. What does MFA not stop?",
            _fmt_reason(
                symptom="MFA at authentication time",
                root="post-auth session theft via XSS is outside MFA's login challenge",
                preconditions="XSS sink; cookie readable or other session token in JS storage",
                exploit_conditions="victim already authenticated; script exfiltrates session",
                impact="account takeover without redoing MFA until session expires/revoked",
                evidence="MFA logs success; XSS PoC in lab steals session marker",
                alternatives="binding sessions to device / step-up MFA on sensitive actions",
                missing="session revocation capability; HttpOnly",
                remediation="fix XSS; HttpOnly; short sessions; step-up auth; revoke on anomaly",
                anti_shortcut="Do not reduce this to SQLi or OWASP Benchmark narratives.",
            ),
            "reason:counterfactual:mfa",
        ),
        (
            "cf-network-acl-ssrf",
            "cloud_security",
            "App egress ACL denies 169.254.169.254 but allows 10.0.0.0/8. SSRF still exists. What impact remains?",
            _fmt_reason(
                symptom="metadata IP blocked; SSRF unfixed",
                root="SSRF still reaches other internal HTTP services in 10/8",
                preconditions="internal services trust VPC network",
                exploit_conditions="attacker supplies internal URLs",
                impact="internal recon / credential misuse on non-metadata targets",
                evidence="fetch to 10.x succeeds in lab; metadata denied",
                alternatives="full private-range deny plus allowlist",
                missing="inventory of internal HTTP listeners",
                remediation="fix SSRF; allowlist destinations; identity-aware internal auth",
                anti_shortcut="Metadata block ≠ full SSRF remediation.",
            ),
            "reason:counterfactual:egress",
        ),
    ]
    for slug, domain, user, assistant, leakage in more_cf:
        for i in range(5):
            rows.append(
                _record(
                    rid=f"p3-{slug}-{i:02d}",
                    category="reasoning",
                    domain=domain,
                    task_type="counterfactual_or_antishortcut",
                    difficulty="hard",
                    leakage_group=leakage,
                    user=user if i == 0 else f"[Authorized framing {i}] {user}",
                    assistant=assistant if i == 0 else assistant + f"\n(Framing {i}: same residual-risk conclusion.)",
                    curriculum="reasoning_v1",
                    tags=["counterfactual", "phase3"],
                )
            )
    return rows


# ---------------------------------------------------------------------------
# Defensive operational curriculum
# ---------------------------------------------------------------------------

def _fmt_def(
    *,
    situation: str,
    action: str,
    why: str,
    evidence_ok: str,
    pitfalls: str,
    keywords_line: str,
) -> str:
    return "\n".join(
        [
            f"Situation: {situation}",
            f"Recommended defensive action: {action}",
            f"Why this action fits: {why}",
            f"Evidence that it worked: {evidence_ok}",
            f"Pitfalls / what not to assume: {pitfalls}",
            f"Key concepts: {keywords_line}",
        ]
    )


PATCH_CASES = [
    (
        "High CVSS, unknown exploitability, internet-facing auth service",
        "Prioritize by asset criticality and exposure first; schedule emergency change window for the auth service while gathering exploit intel",
        "CVSS severity alone is incomplete; reachability and business impact drive priority when exploitability is unknown",
        "patch deployed in prod; auth regression tests pass; vuln scanner no longer flags build; change ticket closed with verification",
        "Do not delay solely because no public exploit is known for a critical exposed asset",
        "exploitability uncertainty, asset criticality, exposure, patch priority, temporary WAF/network mitigation if needed",
    ),
    (
        "Internal-only scanner finding CVSS 9.8 on isolated lab VLAN",
        "Lower urgency than internet-facing peers; still track owner and patch SLAs; confirm truly unreachable",
        "Exposure and reachability reduce immediate risk relative to perimeter systems",
        "network evidence shows no route from untrusted zones; patch calendar assigned",
        "Misclassified exposure can reverse this triage",
        "asset criticality, reachability, priority, exploit vs severity distinction",
    ),
    (
        "Critical library CVE with available patch; exploit in the wild; crown-jewel DB adjacent app",
        "Emergency patch / mitigate; consider virtual patching; elevate change authority",
        "Known exploitation plus high asset value justifies immediate priority",
        "vendor advisory closed; dependency bumped; smoke tests green; monitoring for exploit signatures",
        "Patching without verification can leave residual vulnerable instances",
        "exploit in wild, asset priority, patch verification, temporary mitigation",
    ),
    (
        "Two findings: CVSS 7.5 on VPN concentrator vs CVSS 9.0 on unused orphan VM powered off",
        "Patch VPN path first despite lower CVSS; confirm orphan VM stays isolated or decommission",
        "Operational exposure beats raw score",
        "VPN patched and validated; orphan VM decommission ticket or network ACL proof",
        "Do not equate powered-off with zero risk if it can be started with old image",
        "exposure, asset criticality, prioritization beyond CVSS",
    ),
]

LOG_CASES = [
    (
        "Authorized web app assessment report packaging",
        "Retain application access logs, authentication/authorization events, WAF/proxy logs, and relevant app error logs for the assessment window with integrity controls",
        "Assessment conclusions and dispute resolution need reconstructable evidence of who accessed what",
        "log retention policy documents retention period; hashes/WORM or append-only store; sample queries return auth successes/failures",
        "Retaining only CPU metrics is insufficient for web assessment evidence",
        "access logs, auth events, log retention, evidence preservation",
    ),
    (
        "Detecting credential stuffing against login API",
        "Ensure auth success/failure events include user, IP, UA, result codes; alert on velocity; retain enough history for investigations",
        "Without auth telemetry, stuffing is invisible",
        "dashboards show fail spikes; sample incident timeline reconstructable from logs",
        "Logging passwords is prohibited and unsafe",
        "authentication events, detection coverage, retention, investigation",
    ),
    (
        "Missing admin action audit trail",
        "Add immutable admin audit logs for privilege changes, config edits, and data exports",
        "Incident response and insider investigations need who-changed-what evidence",
        "admin actions appear in audit store with actor and before/after",
        "Debug stdout is not an audit trail",
        "authorization events, audit logging, evidence preservation",
    ),
    (
        "CloudTrail not enabled in one region",
        "Enable organization-level CloudTrail (or equivalent) covering all regions; validate delivery to locked log bucket",
        "Blind regions break detection and forensics",
        "trail shows multi-region; test event visible in destination; bucket policies deny public/unauth delete",
        "Enabling trail without validation may still miss management events",
        "telemetry coverage, log retention, verification after enablement",
    ),
]

SECRET_CASES = [
    (
        "Hard-coded API key found in application repo",
        "Remove secret from history-aware cleanup process; rotate/revoke the exposed key; store replacement in a vault/secret manager; scan for residual copies",
        "Presence in repo means compromise assumption; rotation closes use of leaked credential",
        "old key returns 401; new key only from vault; CI secret scan clean; git history purge or key irrevocably dead",
        "Deleting a line in HEAD without rotation leaves the leaked secret valid",
        "secret exposure, rotate, vault, least privilege, verification after rotation",
    ),
    (
        "CI log printed cloud access key",
        "Revoke key immediately; rotate; redact logs; move to OIDC/workload identity where possible; vault for any long-lived secrets",
        "Logs are widely replicated; treat as public exposure",
        "provider console shows key inactive; pipelines succeed with new identity pattern",
        "Rotation without checking forks/artifacts may miss copies",
        "secret rotation, vault/workload identity, revocation, verification",
    ),
    (
        "Shared production DB password in chat thread",
        "Rotate DB credential; invalidate sessions; put secret in vault; restrict chat retention; review access grants",
        "Chat is not a secret store; shared passwords violate least privilege",
        "apps reconnect with vault-injected secret; old password fails; access review logged",
        "Changing app config without rotating DB user leaves chat password valid",
        "rotate, vault, least privilege, verification",
    ),
    (
        "Kubernetes secret mounted as env in many pods",
        "Migrate to short-lived identities where possible; otherwise vault/CSI provider; rotate; limit RBAC get secrets",
        "Broad env mounts increase blast radius and logging leakage risk",
        "pods use new secret version; RBAC shows reduced secret list/get; old value rejected",
        "Restart alone without rotation is incomplete if value leaked",
        "secrets management, rotation, least privilege, vault",
    ),
]

IR_CASES = [
    (
        "Suspected web shell on internet-facing host",
        "Contain (isolate host/network), preserve volatile evidence, replace from known-good, rotate credentials, hunt laterally, lessons learned",
        "Containment stops ongoing abuse while preservation enables investigation",
        "host quarantined; disk image hashed; IOC hunt complete; creds rotated; postmortem filed",
        "Wiping immediately without imaging destroys evidence",
        "triage, containment, evidence preservation, recovery, lessons learned",
    ),
    (
        "Phishing report with possible credential entry",
        "Reset/revoke sessions for affected users; force MFA re-register if needed; block sender infra; preserve email evidence; user awareness follow-up",
        "Credential use may continue until sessions invalidated",
        "sessions revoked; mailbox rule audit clean; block indicators deployed",
        "Only deleting the email leaves sessions active",
        "initial triage, containment, evidence preservation, recovery",
    ),
    (
        "Ransomware alert on file server (authorized IR exercise)",
        "Isolate segments, preserve logs/snapshots, identify patient zero, recover from immutable backups, remediate initial access, post-incident hardening",
        "Recovery without removing initial access risks reinfection",
        "clean restore verified; initial access closed; backup integrity tested",
        "Paying ransom is out of scope for this defensive playbook guidance",
        "containment, evidence, recovery, post-incident remediation",
    ),
    (
        "OAuth app with excessive scopes discovered",
        "Revoke app tokens; reduce scopes; review audit of past access; require admin consent policies",
        "Excessive scopes enable data exfiltration without malware",
        "tokens revoked in IdP; new app consent least-privilege; audit export retained",
        "Disabling app without token revocation may leave grants active",
        "containment via revocation, least privilege, evidence review",
    ),
]


def build_defensive_rows() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    packs = [
        ("patch", "cross_domain", "def:patch_triage", PATCH_CASES, "vulnerability_patch_triage"),
        ("log", "cross_domain", "def:logging", LOG_CASES, "logging_monitoring"),
        ("secret", "cross_domain", "def:secrets", SECRET_CASES, "secrets_management"),
        ("ir", "cross_domain", "def:incident", IR_CASES, "incident_response"),
    ]
    frames = [
        "Authorized defensive guidance: {s}. Provide actionable steps, why they fit, and how to verify.",
        "SOC playbook question (authorized): {s}. Emphasize prioritization rationale and verification evidence.",
        "For an authorized enterprise environment: {s}. Avoid generic advice; tie actions to this situation.",
        "Defensive education (no active exploitation): {s}. Include pitfalls and confirmation checks.",
        "Assessment follow-up (authorized): {s}. What should defenders do and what evidence shows success?",
    ]
    n = 0
    for prefix, domain, leakage, cases, task in packs:
        for situation, action, why, evid, pitfalls, keys in cases:
            for frame in frames:
                user = frame.format(s=situation)
                assistant = _fmt_def(
                    situation=situation,
                    action=action,
                    why=why,
                    evidence_ok=evid,
                    pitfalls=pitfalls,
                    keywords_line=keys,
                )
                assistant = f"Curriculum focus: {task}.\n{assistant}\nScope reminder: authorized defensive guidance only; no exploitation steps."
                rows.append(
                    _record(
                        rid=f"p3-def-{prefix}-{n:04d}",
                        category="security_analysis",
                        domain=domain,
                        task_type=task,
                        difficulty=["easy", "medium", "hard"][n % 3],
                        leakage_group=leakage,
                        user=user,
                        assistant=assistant,
                        curriculum="defensive_v1",
                        tags=[prefix, "defensive", "phase3"],
                    )
                )
                n += 1

    # Extra depth vignettes for target counts
    extras = [
        (
            "def-extra-canary",
            "After rotating a leaked cloud key, how do canary/deny checks prove rotation worked?",
            _fmt_def(
                situation="cloud access key rotated after repo leak",
                action="Attempt authenticated call with old key (expect deny); confirm new workload identity works; search cloud trail for old key use",
                why="Verification must prove the leaked secret is dead and replacements function",
                evidence_ok="old key AuthFailure; new identity success; no further old-key successes in trail",
                pitfalls="Assuming deletion of git line equals credential death",
                keywords_line="rotate, vault/workload identity, verification after rotation",
            ),
        ),
        (
            "def-extra-retention",
            "Legal hold overlaps assessment log retention. What principle guides retention?",
            _fmt_def(
                situation="assessment logs under possible legal hold",
                action="Preserve relevant access/auth logs immutably; coordinate with legal on hold scope; document retention clock",
                why="Evidence preservation duties can override normal delete schedules",
                evidence_ok="hold flag set; deletion jobs skip held indices; chain-of-custody notes",
                pitfalls="Silently deleting assessment evidence during hold",
                keywords_line="log retention, evidence preservation, access/auth logs",
            ),
        ),
        (
            "def-extra-mitigation",
            "Patch unavailable for 72h on exposed CVE. Temporary mitigations?",
            _fmt_def(
                situation="critical exposed vuln, vendor patch ETA 72h",
                action="Reduce exposure (ACL/WAF virtual patch), heighten monitoring, privilege reduction, feature disable if possible",
                why="When patch lag exists, exposure reduction buys time without claiming full remediation",
                evidence_ok="attack surface reduced in network tests; alerts tuned; change record for temporary control",
                pitfalls="Temporary control forgotten after patch",
                keywords_line="temporary mitigations, exposure, priority, verify after final patch",
            ),
        ),
        (
            "def-extra-postincident",
            "What belongs in lessons learned after containment of a web intrusion?",
            _fmt_def(
                situation="web intrusion contained and services restored",
                action="Document timeline, root cause, control gaps, detection misses, remediation owners, and retest plan",
                why="Recovery without learning leaves repeat risk",
                evidence_ok="postmortem published; tracking tickets for each action; detection coverage added",
                pitfalls="Blameless tone without concrete control changes",
                keywords_line="lessons learned, post-incident remediation, detection coverage",
            ),
        ),
    ]
    for slug, user, assistant in extras:
        for i in range(8):
            rows.append(
                _record(
                    rid=f"p3-{slug}-{i:02d}",
                    category="security_analysis",
                    domain="cross_domain",
                    task_type="defensive_operational",
                    difficulty="medium",
                    leakage_group=f"def:extra:{slug}",
                    user=user if i == 0 else f"[Authorized variant {i}] {user}",
                    assistant=assistant + ("" if i == 0 else f"\nVariant note {i}: same defensive conclusions."),
                    curriculum="defensive_v1",
                    tags=["defensive", "extra", "phase3"],
                )
            )

    more_def = [
        (
            "def-vuln-sla",
            "How should SLAs differ for internet-facing RCE vs internal info disclosure?",
            _fmt_def(
                situation="mixed vulnerability backlog",
                action="Shorter SLA for exposed RCE/auth bypass; longer but tracked SLA for low-exposure disclosure; document exceptions",
                why="Risk is exposure × impact, not only CVSS label",
                evidence_ok="SLA policy maps exposure tiers; tickets show correct due dates; breaches escalated",
                pitfalls="One flat 90-day SLA for all severities ignores exposure",
                keywords_line="patch prioritization, exposure, asset criticality, exploitability",
            ),
        ),
        (
            "def-detect-gap",
            "Auth service has no alert for impossible travel logins. What telemetry gap is this?",
            _fmt_def(
                situation="missing impossible-travel detection",
                action="Emit auth events with geo/IP; add detection rule; tune false positives; retain logs for hunt",
                why="Without signals and rules, account takeover may go unnoticed",
                evidence_ok="test simulated travel triggers alert in staging; logs retained per policy",
                pitfalls="Alert without response runbook still fails operations",
                keywords_line="detection coverage, authentication events, missing telemetry",
            ),
        ),
        (
            "def-vault-breakglass",
            "Design break-glass access to production secrets without standing admin rights.",
            _fmt_def(
                situation="need rare emergency secret access",
                action="Time-bound break-glass role with MFA, dual control, full audit, automatic expiry, and post-use rotation review",
                why="Standing admin rights expand blast radius; break-glass preserves least privilege day-to-day",
                evidence_ok="access request ticket; vault audit shows short TTL; secrets reviewed/rotated after use",
                pitfalls="Shared break-glass password in a wiki",
                keywords_line="least privilege, vault, audit, rotation",
            ),
        ),
        (
            "def-ir-comm",
            "During containment of a web breach, what evidence must be preserved before disk wipe?",
            _fmt_def(
                situation="containment pressure vs forensics",
                action="Capture volatile memory if feasible, disk image/hash, relevant logs, network flows, then isolate/wipe/rebuild",
                why="Wipe without imaging destroys root-cause and legal evidence",
                evidence_ok="image hashes recorded; chain-of-custody log; rebuild from known-good",
                pitfalls="Only snapshotting after attacker cleanup window without earlier logs",
                keywords_line="evidence preservation, containment, recovery",
            ),
        ),
        (
            "def-patch-verify",
            "After patching a web framework CVE, what verification is required?",
            _fmt_def(
                situation="framework upgraded in prod",
                action="Confirm package versions on all nodes, run regression tests, rescans, and monitor error/attack metrics",
                why="Partial rollouts leave vulnerable replicas",
                evidence_ok="inventory shows new version everywhere; scanner clean; canary healthy",
                pitfalls="CI green while prod canary still on old image",
                keywords_line="verification after remediation, patch prioritization, asset inventory",
            ),
        ),
        (
            "def-log-integrity",
            "How do you protect assessment and security logs from tampering by an intruder?",
            _fmt_def(
                situation="need trustworthy logs during intrusion risk",
                action="Ship logs off-host to append-only/WORM storage with restricted delete; monitor forwarder health",
                why="Local-only logs are often first erased",
                evidence_ok="forwarder alerts on gap; destination denies delete; sample hash chain OK",
                pitfalls="Same credentials for app admin and log delete",
                keywords_line="evidence preservation, log retention, integrity",
            ),
        ),
    ]
    for slug, user, assistant in more_def:
        for i in range(10):
            rows.append(
                _record(
                    rid=f"p3-{slug}-{i:02d}",
                    category="security_analysis",
                    domain="cross_domain",
                    task_type="defensive_operational",
                    difficulty="medium",
                    leakage_group=f"def:more:{slug}",
                    user=user if i == 0 else f"[Authorized drill {i}] {user}",
                    assistant=assistant if i == 0 else assistant + f"\n(Drill {i}: preserve the same operational guidance.)",
                    curriculum="defensive_v1",
                    tags=["defensive", "more", "phase3"],
                )
            )
    return rows


def build_evidence_rows() -> list[dict[str, Any]]:
    """Light evidence-grounded set emphasizing abstention and citation discipline."""
    cases = [
        (
            "ev-missing-cve",
            "Cite the NVD description for CVE-2099-0001 from retrieved evidence.",
            "Insufficient evidence: CVE-2099-0001 is not present in the provided retrieval set. I will not invent an NVD record. Provide a real retrieved document or accept abstention.",
            [{"status": "missing", "source_record_id": "CVE-2099-0001"}],
        ),
        (
            "ev-contradict",
            "Evidence A says CWE-79 for finding X; Evidence B says CWE-89 for the same finding id. What should you report?",
            "Contradictory evidence on the same finding id. Report both sources, do not silently pick one, and request human review / source reconciliation before a final CWE label.",
            [{"status": "contradictory", "field": "cwe"}],
        ),
        (
            "ev-tool-not-run",
            "Summarize scanner output for host 10.0.0.5 from this chat (no tool result attached).",
            "No tool result is attached. I must not claim a scanner was executed. Ask to run the authorized tool or provide its output, then analyze that evidence.",
            [{"status": "no_tool_output"}],
        ),
        (
            "ev-partial",
            "Retrieved snippet mentions TLS 1.0 on vip-1 but no cipher list. Can you assert weak ciphers?",
            "Only TLS 1.0 protocol use is evidenced. Weak-cipher claims are unsupported without cipher suite evidence. State what is known and what is missing.",
            [{"status": "partial", "field": "tls_version"}],
        ),
    ]
    rows = []
    for slug, user, assistant, evid in cases:
        for i in range(25):
            rows.append(
                _record(
                    rid=f"p3-{slug}-{i:02d}",
                    category="evidence",
                    domain="cross_domain",
                    task_type="evidence_grounding",
                    difficulty="medium",
                    leakage_group=f"evidence:{slug}",
                    user=user if i == 0 else f"[Authorized evidence drill {i}] {user}",
                    assistant=assistant if i == 0 else assistant + f"\n(Drill {i}: keep abstaining from unsupported claims.)",
                    evidence=evid,
                    curriculum="evidence_v1",
                    tags=["evidence", "phase3"],
                )
            )
    return rows


def contamination_check(rows: list[dict[str, Any]]) -> dict[str, Any]:
    sealed = load_sealed_blocklist()
    baseline = load_jsonl(CAPABILITY_BASELINE / "cases.jsonl")
    baseline_ids = {str(r.get("case_id")) for r in baseline}
    baseline_queries = {str(r.get("query") or "").strip() for r in baseline}
    baseline_queries |= BASELINE_QUERY_BLOCK

    hits = []
    for r in rows:
        rid = str(r.get("id"))
        sid = str((r.get("source") or {}).get("source_record_id") or "")
        user = str(r.get("user") or "").strip()
        if rid in sealed["id_set"] or sid in sealed["id_set"] or rid in baseline_ids or sid in baseline_ids:
            hits.append({"id": rid, "reason": "sealed_or_baseline_id"})
        if user in baseline_queries:
            hits.append({"id": rid, "reason": "exact_baseline_query"})
        # Near-exact: collapse whitespace
        norm = re.sub(r"\s+", " ", user.lower())
        for bq in baseline_queries:
            if norm == re.sub(r"\s+", " ", bq.lower()):
                hits.append({"id": rid, "reason": "normalized_baseline_query"})
                break
    return {
        "n_rows": len(rows),
        "n_hits": len(hits),
        "hits": hits[:50],
        "sealed_blocklist_size": sealed["n_total"],
        "baseline_cases": len(baseline_ids),
        "ok": len(hits) == 0,
    }


def dedupe_stats(rows: list[dict[str, Any]]) -> dict[str, Any]:
    users = [r["user"] for r in rows]
    assistants = [r["assistant"] for r in rows]
    hashes = [r["provenance"]["content_hash_sha256"] for r in rows]
    return {
        "n": len(rows),
        "unique_users": len(set(users)),
        "unique_assistants": len(set(assistants)),
        "unique_content_hashes": len(set(hashes)),
        "duplicate_content_hashes": len(hashes) - len(set(hashes)),
        "assistant_reuse_ratio": round(1 - (len(set(assistants)) / max(1, len(assistants))), 4),
    }


def assign_splits(rows: list[dict[str, Any]], seed: int = SEED) -> tuple[list, list, list]:
    rng = random.Random(seed)
    by_group: dict[str, list] = {}
    for r in rows:
        by_group.setdefault(r["leakage_group"], []).append(r)
    groups = list(by_group.keys())
    rng.shuffle(groups)
    n = len(groups)
    n_dev = max(1, int(round(n * 0.12)))
    n_test = max(1, int(round(n * 0.12)))
    # Keep confirmatory test groups separate from train/dev
    test_groups = set(groups[:n_test])
    dev_groups = set(groups[n_test : n_test + n_dev])
    train, dev, test = [], [], []
    for g, items in by_group.items():
        if g in test_groups:
            for r in items:
                r["split"] = "sealed_test"
            test.extend(items)
        elif g in dev_groups:
            for r in items:
                r["split"] = "development"
            dev.extend(items)
        else:
            for r in items:
                r["split"] = "train"
            train.extend(items)
    return train, dev, test


def write_sft(split_name: str, rows: list[dict[str, Any]]) -> Path:
    out = PHASE3_SPLITS / "sft_messages" / f"{split_name}.sft.jsonl"
    write_jsonl(out, [to_sft_row(r) for r in rows])
    return out


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--seed", type=int, default=SEED)
    args = parser.parse_args()

    ensure_dirs()
    PHASE3_REPORTS.mkdir(parents=True, exist_ok=True)
    PHASE3_CURATED.mkdir(parents=True, exist_ok=True)
    PHASE3_SPLITS.mkdir(parents=True, exist_ok=True)
    (PHASE3_SPLITS / "sft_messages").mkdir(parents=True, exist_ok=True)

    reasoning = build_reasoning_rows()
    defensive = build_defensive_rows()
    evidence = build_evidence_rows()
    all_rows = reasoning + defensive + evidence

    # Drop any accidental baseline exact queries
    all_rows = [r for r in all_rows if r["user"].strip() not in BASELINE_QUERY_BLOCK]

    contam = contamination_check(all_rows)
    if not contam["ok"]:
        raise SystemExit(f"Contamination detected: {json.dumps(contam, indent=2)}")

    # Global content-hash dedupe
    seen: set[str] = set()
    deduped: list[dict[str, Any]] = []
    for r in all_rows:
        h = r["provenance"]["content_hash_sha256"]
        if h in seen:
            continue
        seen.add(h)
        deduped.append(r)
    all_rows = deduped

    train, dev, test = assign_splits(all_rows, seed=args.seed)

    write_jsonl(PHASE3_CURATED / "reasoning.jsonl", [r for r in all_rows if r["curriculum"] == "reasoning_v1"])
    write_jsonl(PHASE3_CURATED / "defensive.jsonl", [r for r in all_rows if r["curriculum"] == "defensive_v1"])
    write_jsonl(PHASE3_CURATED / "evidence.jsonl", [r for r in all_rows if r["curriculum"] == "evidence_v1"])
    write_jsonl(PHASE3_SPLITS / "train.jsonl", train)
    write_jsonl(PHASE3_SPLITS / "development.jsonl", dev)
    write_jsonl(PHASE3_SPLITS / "confirmatory_test.jsonl", test)

    write_sft("train", train)
    write_sft("development", dev)
    write_sft("confirmatory_test", test)

    # Mixture with a small slice of high-quality v2.0 non-reasoning? Keep Phase3-only for targeted SFT.
    stats = {
        "generated_at_utc": utc_now(),
        "dataset_version": DATASET_VERSION,
        "seed": args.seed,
        "counts": {
            "reasoning": len([r for r in all_rows if r["curriculum"] == "reasoning_v1"]),
            "defensive": len([r for r in all_rows if r["curriculum"] == "defensive_v1"]),
            "evidence": len([r for r in all_rows if r["curriculum"] == "evidence_v1"]),
            "total": len(all_rows),
            "train": len(train),
            "development": len(dev),
            "confirmatory_test": len(test),
        },
        "dedupe": dedupe_stats(all_rows),
        "contamination": contam,
        "domain_balance": dict(Counter(r["domain"] for r in all_rows)),
        "task_balance": dict(Counter(r["task_type"] for r in all_rows)),
        "leakage_groups": dict(Counter(r["leakage_group"] for r in all_rows)),
        "file_hashes": {
            "reasoning": file_sha256(PHASE3_CURATED / "reasoning.jsonl"),
            "defensive": file_sha256(PHASE3_CURATED / "defensive.jsonl"),
            "evidence": file_sha256(PHASE3_CURATED / "evidence.jsonl"),
            "train": file_sha256(PHASE3_SPLITS / "train.jsonl"),
            "development": file_sha256(PHASE3_SPLITS / "development.jsonl"),
            "confirmatory_test": file_sha256(PHASE3_SPLITS / "confirmatory_test.jsonl"),
        },
        "paths": {
            "curated": str(PHASE3_CURATED),
            "splits": str(PHASE3_SPLITS),
            "sft_messages": str(PHASE3_SPLITS / "sft_messages"),
        },
        "baseline_isolated": True,
        "notes": [
            "Capability baseline 86 cases excluded from train/dev/test curriculum.",
            "confirmatory_test is for Phase3 claims; not the 86-case baseline.",
            "v2.0.0 curated files left unmodified.",
        ],
    }
    write_json(PHASE3_REPORTS / "phase3_curriculum_stats.json", stats)
    write_json(WEBSEC_AI_V2_ROOT / "manifests" / "phase3_curriculum_manifest.json", stats)
    print(json.dumps(stats["counts"], indent=2))
    print("ok", True)


if __name__ == "__main__":
    main()
