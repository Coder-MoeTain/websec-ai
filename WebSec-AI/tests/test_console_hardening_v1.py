"""Console hardening tests: secret vault, integrity tags, redaction."""

from __future__ import annotations

import pytest

from research.console_hardening_v1 import (
    EncryptionUnavailable,
    SecretVault,
    encryption_available,
    integrity_tag,
    load_key_from_env,
    redact_mapping,
    redact_secrets,
    verify_integrity_tag,
)
from research.console_hardening_v1.secret_vault import generate_key_b64

# --- integrity (dependency-free) ---------------------------------------------


def test_integrity_tag_round_trip() -> None:
    tag = integrity_tag("s3cr3t", table="secrets", column="api_key", key=b"k")
    assert verify_integrity_tag("s3cr3t", tag, table="secrets", column="api_key", key=b"k")


def test_integrity_detects_tampered_value() -> None:
    tag = integrity_tag("s3cr3t", table="secrets", column="api_key", key=b"k")
    assert not verify_integrity_tag("s3cr3u", tag, table="secrets", column="api_key", key=b"k")


def test_integrity_is_bound_to_column() -> None:
    tag = integrity_tag("v", table="secrets", column="api_key", key=b"k")
    # The same value+key but a different column must not verify.
    assert not verify_integrity_tag("v", tag, table="secrets", column="proxy_pw", key=b"k")


# --- redaction (dependency-free) ---------------------------------------------


def test_redact_bearer_and_authorization() -> None:
    assert "REDACTED" in redact_secrets("Authorization: Bearer abcdef123456")
    assert "abcdef123456" not in redact_secrets("Bearer abcdef123456")


def test_redact_json_and_kv_secrets() -> None:
    out = redact_secrets('{"password": "hunter2", "note": "ok"}')
    assert "hunter2" not in out and "ok" in out
    out2 = redact_secrets("api_key=AKIARANDOMSECRETVALUE token: zzz999longtoken")
    assert "AKIARANDOMSECRETVALUE" not in out2
    assert "zzz999longtoken" not in out2


def test_redact_jwt_and_aws_key() -> None:
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.c2lnbmF0dXJlX3ZhbHVl"
    assert "REDACTED" in redact_secrets(f"token {jwt}")
    assert "REDACTED" in redact_secrets("key AKIAIOSFODNN7EXAMPLE here")


def test_redact_mapping_recurses_and_masks_keys() -> None:
    data = {"user": "pat", "secret_key": "abc", "nested": {"token": "xyz", "keep": 1}}
    out = redact_mapping(data)
    assert out["user"] == "pat"
    assert out["secret_key"] == "***REDACTED***"
    assert out["nested"]["token"] == "***REDACTED***"
    assert out["nested"]["keep"] == 1


def test_redact_non_string_passthrough() -> None:
    assert redact_secrets(1234) == 1234


# --- key loading -------------------------------------------------------------


def test_load_key_from_env_absent(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("WEBSEC_SECRET_KEY", raising=False)
    assert load_key_from_env() is None


def test_load_key_from_env_bad_length(monkeypatch: pytest.MonkeyPatch) -> None:
    import base64

    monkeypatch.setenv("WEBSEC_SECRET_KEY", base64.b64encode(b"tooshort").decode())
    with pytest.raises(EncryptionUnavailable):
        load_key_from_env()


# --- AES vault (needs cryptography; skipped when absent) ----------------------


def test_vault_requires_backend_or_raises() -> None:
    if encryption_available():
        vault = SecretVault(key=b"0" * 32)
        sealed = vault.seal("hunter2", table="secrets", column="api_key")
        assert "hunter2" not in sealed
        assert vault.open(sealed, table="secrets", column="api_key") == "hunter2"
        # AAD binding: opening under a different column must fail.
        with pytest.raises(Exception):
            vault.open(sealed, table="secrets", column="proxy_pw")
    else:
        with pytest.raises(EncryptionUnavailable):
            SecretVault(key=b"0" * 32)


@pytest.mark.skipif(not encryption_available(), reason="cryptography not installed")
def test_vault_tamper_detection() -> None:
    import base64

    vault = SecretVault(key=b"1" * 32)
    sealed = vault.seal("topsecret", table="t", column="c")
    scheme, col, token = sealed.split(":", 2)
    blob = bytearray(base64.b64decode(token))
    blob[-1] ^= 0x01  # flip a ciphertext bit
    tampered = f"{scheme}:{col}:{base64.b64encode(bytes(blob)).decode()}"
    with pytest.raises(Exception):
        vault.open(tampered, table="t", column="c")


def test_generate_key_b64_is_32_bytes() -> None:
    import base64

    assert len(base64.b64decode(generate_key_b64())) == 32
