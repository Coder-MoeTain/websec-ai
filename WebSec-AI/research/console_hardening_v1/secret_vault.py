"""AES-256-GCM secret sealing bound to a logical column (AAD).

Each sealed value carries its own random 96-bit nonce and is authenticated with
Additional Authenticated Data of the form ``table.column``, so a ciphertext
cannot be lifted from one field and replayed into another. This mirrors ARTEX's
AES-GCM-with-per-column-AAD design (ADR-003); the implementation is independent
and MIT-licensed.

The AES backend requires the ``cryptography`` package. When it is absent,
:func:`encryption_available` is False and :meth:`SecretVault.seal` raises
:class:`EncryptionUnavailable` with a clear message, rather than silently
falling back to something that is not encryption.
"""

from __future__ import annotations

import base64
import os
from dataclasses import dataclass

try:  # pragma: no cover - import guard
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # type: ignore

    _HAVE_CRYPTO = True
except Exception:  # pragma: no cover
    AESGCM = None  # type: ignore
    _HAVE_CRYPTO = False

_KEY_ENV = "WEBSEC_SECRET_KEY"  # base64 of 32 raw bytes
_NONCE_BYTES = 12
_SCHEME = "websec-aesgcm-v1"


class EncryptionUnavailable(RuntimeError):
    """Raised when sealing is attempted without an AES backend or key."""


def encryption_available() -> bool:
    """True when the AES-256-GCM backend is importable."""
    return _HAVE_CRYPTO


def load_key_from_env(env: str = _KEY_ENV) -> bytes | None:
    """Load a 32-byte key from a base64 env var, or None if unset.

    Raises EncryptionUnavailable when the value is present but not a valid
    32-byte key, so a misconfiguration fails loudly rather than weakly.
    """
    raw = os.environ.get(env, "").strip()
    if not raw:
        return None
    try:
        key = base64.b64decode(raw, validate=True)
    except Exception as exc:  # noqa: BLE001
        raise EncryptionUnavailable(f"{env} is not valid base64") from exc
    if len(key) != 32:
        raise EncryptionUnavailable(f"{env} must decode to 32 bytes (got {len(key)})")
    return key


def generate_key_b64() -> str:
    """Convenience: a fresh base64 256-bit key for operators to store safely."""
    return base64.b64encode(os.urandom(32)).decode("ascii")


def _aad(table: str, column: str) -> bytes:
    return f"{_SCHEME}|{table}.{column}".encode("utf-8")


@dataclass
class SecretVault:
    """Seal/open secrets with a 256-bit key, bound to ``table.column``."""

    key: bytes

    def __post_init__(self) -> None:
        if not encryption_available():
            raise EncryptionUnavailable(
                "AES-256-GCM backend unavailable: install the 'cryptography' package"
            )
        if not isinstance(self.key, (bytes, bytearray)) or len(self.key) != 32:
            raise EncryptionUnavailable("key must be exactly 32 bytes")

    @classmethod
    def from_env(cls, env: str = _KEY_ENV) -> "SecretVault | None":
        key = load_key_from_env(env)
        if key is None:
            return None
        return cls(key=key)

    def seal(self, plaintext: str, *, table: str, column: str) -> str:
        if not encryption_available():
            raise EncryptionUnavailable("cannot seal without the AES backend")
        nonce = os.urandom(_NONCE_BYTES)
        aesgcm = AESGCM(self.key)  # type: ignore[call-arg]
        ct = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), _aad(table, column))
        token = base64.b64encode(nonce + ct).decode("ascii")
        return f"{_SCHEME}:{table}.{column}:{token}"

    def open(self, sealed: str, *, table: str, column: str) -> str:
        try:
            scheme, col, token = sealed.split(":", 2)
        except ValueError as exc:
            raise EncryptionUnavailable("malformed sealed value") from exc
        if scheme != _SCHEME or col != f"{table}.{column}":
            # AAD mismatch is also enforced cryptographically below; this is a
            # fast structural check that the value belongs to this field.
            raise EncryptionUnavailable("sealed value does not belong to this field")
        blob = base64.b64decode(token, validate=True)
        nonce, ct = blob[:_NONCE_BYTES], blob[_NONCE_BYTES:]
        aesgcm = AESGCM(self.key)  # type: ignore[call-arg]
        return aesgcm.decrypt(nonce, ct, _aad(table, column)).decode("utf-8")
