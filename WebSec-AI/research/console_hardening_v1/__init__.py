"""Console hardening v1: secret handling for the research console.

Clean-room Python reimplementation of ARTEX's "secrets -> disk/log" boundary
(AGPL-3.0): secrets sealed at rest with AES-256-GCM bound to their logical
column, and secrets masked before they reach a log or an export. No ARTEX code
is copied; MIT-licensed as part of WebSec-AI.

Dependency note: confidential sealing uses the ``cryptography`` package's
AES-256-GCM. That package is not currently installed in the research venv and
the server has no outbound network, so :func:`encryption_available` returns
False until it is installed (``pip install cryptography``, pinned). The
dependency-free layers -- :mod:`redaction` (log/export masking) and
:mod:`integrity` (HMAC-SHA256 tamper tags) -- work now regardless.
"""

from __future__ import annotations

from research.console_hardening_v1.integrity import (
    integrity_tag,
    verify_integrity_tag,
)
from research.console_hardening_v1.redaction import redact_secrets, redact_mapping
from research.console_hardening_v1.secret_vault import (
    EncryptionUnavailable,
    SecretVault,
    encryption_available,
    load_key_from_env,
)

__all__ = [
    "integrity_tag",
    "verify_integrity_tag",
    "redact_secrets",
    "redact_mapping",
    "EncryptionUnavailable",
    "SecretVault",
    "encryption_available",
    "load_key_from_env",
]
