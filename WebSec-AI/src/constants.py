"""Shared constants for WebSec-Dataset v1.0."""

from __future__ import annotations

DATASET_NAME = "WebSec-Dataset"
DATASET_VERSION = "1.0.0"

LANGUAGES = ("php", "python", "javascript", "java")

CWE_NAMES = {
    "CWE-89": "SQL Injection",
    "CWE-79": "Cross-Site Scripting",
    "CWE-78": "OS Command Injection",
    "CWE-22": "Path Traversal",
    "CWE-502": "Insecure Deserialization",
    "CWE-918": "Server-Side Request Forgery",
    "CWE-287": "Improper Authentication",
    "CWE-862": "Missing Authorization",
    "CWE-798": "Hardcoded Credentials",
    "CWE-327": "Weak Cryptography",
}

CODEBERT_REPOSITORY = "microsoft/codebert-base"
CODEBERT_HUB_URL = "https://huggingface.co/microsoft/codebert-base"

LANGUAGE_EXTENSIONS = {
    ".php": "php",
    ".py": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".java": "java",
}

REMEDIATION = {
    "CWE-89": "Use parameterized queries or a prepared statement. Bind untrusted values as parameters instead of concatenating them into the SQL string.",
    "CWE-79": "Encode untrusted data for the HTML context where it is inserted, or insert it as text rather than markup.",
    "CWE-78": "Pass command arguments as a list to the process API and do not invoke a shell. Validate each argument against an allowlist when it selects a program or a path.",
    "CWE-22": "Resolve the requested path and reject it when the result is outside the intended root directory.",
    "CWE-502": "Do not deserialize untrusted object graphs. Accept a restricted data format and copy only expected fields.",
    "CWE-918": "Allowlist the scheme and host of any URL the server fetches, and reject other destinations.",
    "CWE-287": "Require a verified authentication result before running the protected action.",
    "CWE-862": "After authentication, check that the caller is allowed to perform this action on this object.",
    "CWE-798": "Load secrets from a secret store or the process environment. Do not embed them in source code.",
    "CWE-327": "Use a password hashing function designed for passwords, or an authenticated encryption mode, instead of a broken or obsolete construction.",
}
