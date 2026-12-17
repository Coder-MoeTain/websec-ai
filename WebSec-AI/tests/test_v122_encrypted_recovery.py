"""Opt-in encrypted recovery drill: synthetic evidence and local files only."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import time
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest

from src.pilot.passive_jobs import Store

ROOT = Path(__file__).resolve().parents[1]
PROFILE_ERROR = "Expected a CMS AuthEnvelopedData envelope using AES-256-GCM"
DECRYPT_ERROR = "OpenSSL refused to decrypt or authenticate the snapshot"


def _sha256(data):
    return hashlib.sha256(data).hexdigest()


def _report_sha256(report):
    return _sha256(json.dumps(report, sort_keys=True, separators=(",", ":")).encode())


def _run(*args, env=None, check=True):
    result = subprocess.run(
        args, cwd=ROOT, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=60,
    )
    if check and result.returncode:
        # Never include stdout: a failed decrypt can emit unauthenticated bytes.
        pytest.fail(f"{Path(args[0]).name} exited {result.returncode}: "
                    f"{result.stderr.decode(errors='replace')}")
    return result


def _cli(database, *args):
    env = {**os.environ, "WEBSEC_PASSIVE_DB": str(database),
           "WEBSEC_PASSIVE_MAX_PENDING": "32", "WEBSEC_PASSIVE_LEASE_SECONDS": "300"}
    return _run(sys.executable, "-m", "src.pilot.passive_cli", *args, env=env).stdout


def _recipient(openssl, directory, name, config):
    cert, key = directory / f"{name}.crt.pem", directory / f"{name}.key.pem"
    _run(openssl, "req", "-config", config, "-x509", "-newkey", "rsa:3072", "-sha256", "-noenc",
         "-days", "1", "-subj", f"/CN={name}", "-keyout", key, "-out", cert)
    return cert, key


def _encrypt(openssl, snapshot, artifact, cert, algorithm="-aes-256-gcm"):
    _run(openssl, "cms", "-encrypt", "-binary", "-outform", "DER", algorithm,
         "-in", snapshot, "-out", artifact, "-recip", cert, "-keyopt", "rsa_padding_mode:oaep",
         "-keyopt", "rsa_oaep_md:sha256")


def _restore(openssl, artifact, identity, destination, expected_sha256):
    # `cms -decrypt` also accepts legacy unauthenticated EnvelopedData. Require
    # this drill's authenticated profile before using that generic command.
    inspected = _run(openssl, "cms", "-cmsout", "-print", "-noout",
                     "-inform", "DER", "-in", artifact, check=False)
    if inspected.returncode or not {
        b"contentType: id-smime-ct-authEnvelopedData (1.2.840.113549.1.9.16.1.23)",
        b"algorithm: aes-256-gcm (2.16.840.1.101.3.4.1.46)",
    }.issubset({line.strip() for line in inspected.stdout.splitlines()}):
        raise ValueError(PROFILE_ERROR)
    cert, key = identity
    decrypted = _run(openssl, "cms", "-decrypt", "-binary", "-inform", "DER",
                     "-in", artifact, "-recip", cert, "-inkey", key, check=False)
    if decrypted.returncode:
        raise ValueError(DECRYPT_ERROR)
    if _sha256(decrypted.stdout) != expected_sha256:
        raise ValueError("Authenticated snapshot SHA-256 does not match the backup")
    # Only authenticated, matching bytes reach a scratch file or the SQLite CLI.
    with TemporaryDirectory(prefix="verified-", dir=destination.parent) as temp:
        snapshot = Path(temp) / "snapshot.sqlite3"
        snapshot.write_bytes(decrypted.stdout)
        _cli(destination, "restore", snapshot, destination)


def _submit(database, capture, path):
    capture.write_text(json.dumps({"log": {"version": "1.2", "entries": [{
        "request": {"method": "GET", "url": f"https://recovery.invalid/{path}", "headers": []},
        "response": {"status": 200, "headers": []},
    }]}}), encoding="utf-8")
    job = json.loads(_cli(database, "submit", "--capture", "har", capture))
    assert job["status"] == "queued"
    return job["job_id"], _sha256(capture.read_bytes())


def _check_job(store, job_id, input_sha, path):
    job = store.get(job_id)
    assert job is not None
    assert (job["status"], job["attempts"]) == ("succeeded", 1)
    report = job["result"]
    assert report["inputs"] == [{"kind": "har", "sha256": input_sha}]
    capture, = report["traffic"]
    assert (capture["url"], capture["method"], capture["status"]) == (
        f"https://recovery.invalid/{path}", "GET", 200,
    )
    assert capture["evidence_refs"] == [
        {"kind": "har", "collection": "log.entries", "index": 0, "input_sha256": input_sha},
    ]
    assert report["tested_endpoints"] is None
    audit = store.audit(job_id)
    assert [(row["event"], row["actor"], row["from_status"], row["to_status"], row["details"])
            for row in reversed(audit)] == [
        ("submitted", "local-operator", None, "queued", {"attempt": 0, "reason": None}),
        ("claimed", "worker", "queued", "running", {"attempt": 1, "reason": None}),
        ("succeeded", "worker", "running", "succeeded", {"attempt": 1, "reason": None}),
    ]
    return job, audit


def test_v122_encrypted_recovery(tmp_path):
    openssl = os.environ.get("WEBSEC_TEST_OPENSSL")
    if not openssl:
        pytest.skip("Set WEBSEC_TEST_OPENSSL to an OpenSSL 3 executable with CMS and AES-GCM support.")
    version = _run(openssl, "version").stdout.decode().strip()

    with TemporaryDirectory(prefix="drill-", dir=tmp_path) as temp:
        root = Path(temp)
        keys, media, recovery = (root / label for label in ("key-custody", "backup-media", "recovery"))
        for directory in (keys, media, recovery):
            directory.mkdir(mode=0o700)
        # Git for Windows' OpenSSL must not depend on the machine's req config.
        config = root / "openssl.cnf"
        config.write_text("[req]\ndistinguished_name = fixture_dn\n[fixture_dn]\n", encoding="ascii")
        recipient = _recipient(openssl, keys, "drill-recipient", config)
        wrong_recipient = _recipient(openssl, keys, "drill-wrong-recipient", config)
        with TemporaryDirectory(prefix="source-", dir=root) as source:
            live = Path(source) / "live.sqlite3"
            original_id, input_hash = _submit(live, Path(source) / "original.har", "original")
            snapshot = Path(source) / "snapshot.sqlite3"
            with closing(sqlite3.connect(live, isolation_level=None)) as reader:
                # Pin the pre-worker WAL view while the real worker and backup run.
                reader.execute("BEGIN")
                assert reader.execute("SELECT status FROM jobs").fetchall() == [("queued",)]
                _cli(live, "worker", "--once")
                assert reader.execute("SELECT status FROM jobs").fetchall() == [("queued",)]
                assert live.with_name(live.name + "-wal").stat().st_size > 0
                _cli(live, "backup", snapshot)
            store = Store(live)
            original, original_audit = _check_job(store, original_id, input_hash, "original")
            assert store.health()["worker_heartbeat_at"] is not None
            report_hash = _report_sha256(original["result"])
            snapshot_hash = _sha256(snapshot.read_bytes())
            envelope = Path(source) / "assessment.cms"
            _encrypt(openssl, snapshot, envelope, recipient[0])
            encrypted = envelope.read_bytes()
            ciphertext_hash = _sha256(encrypted)
            assert b"SQLite format 3\x00" not in encrypted
            shutil.copyfile(envelope, media / envelope.name)
            # A syntactically valid, decryptable CBC CMS envelope is not acceptable.
            _encrypt(openssl, snapshot, recovery / "unauthenticated.cms", recipient[0], "-aes-256-cbc")
            later_id, later_hash = _submit(live, Path(source) / "later.har", "after-snapshot")
            _cli(live, "worker", "--once")
            _check_job(store, later_id, later_hash, "after-snapshot")

        assert not live.exists() and not snapshot.exists()
        source_loss = datetime.now(timezone.utc)
        assert list(media.iterdir()) == [media / "assessment.cms"]
        restore_start = time.monotonic()
        received = recovery / "assessment.cms"
        shutil.copyfile(media / received.name, received)
        assert _sha256(received.read_bytes()) == ciphertext_hash
        restored = recovery / "restored.sqlite3"
        assert not restored.exists()
        _restore(openssl, received, recipient, restored, snapshot_hash)
        store = Store(restored)
        assert store.health()["worker_heartbeat_at"] is None
        assert [job["job_id"] for job in store.list()] == [original_id]
        assert store.get(later_id) is None and store.audit(later_id) == []
        result, audit = _check_job(store, original_id, input_hash, "original")
        assert result == original and audit == original_audit
        assert _report_sha256(result["result"]) == report_hash

        new_id, new_hash = _submit(restored, recovery / "new.har", "after-restore")
        assert new_id != original_id and new_hash != input_hash
        _cli(restored, "worker", "--once")
        _, new_audit = _check_job(store, new_id, new_hash, "after-restore")
        assert store.get(original_id) == original and store.audit(original_id) == original_audit
        assert {job["job_id"] for job in store.list()} == {original_id, new_id}
        assert len(store.audit()) == len(original_audit) + len(new_audit)
        assert json.loads(_cli(restored, "health", "--require-worker"))["status"] == "online"
        with closing(sqlite3.connect(restored.as_uri() + "?mode=ro", uri=True)) as db:
            assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
            assert db.execute("PRAGMA foreign_key_check").fetchall() == []
        local_restore_seconds = time.monotonic() - restore_start

        # DER AuthEnvelopedData written here ends with the GCM tag. Flip its
        # last byte, preserving the DER structure and encryption profile.
        tampered = recovery / "tampered.cms"
        tampered.write_bytes(encrypted[:-1] + bytes([encrypted[-1] ^ 1]))
        for name, artifact, identity, error in (
            ("missing-key", received, (recipient[0], keys / "absent.key.pem"), DECRYPT_ERROR),
            ("wrong-key", received, wrong_recipient, DECRYPT_ERROR),
            ("tampered-tag", tampered, recipient, DECRYPT_ERROR),
            ("unauthenticated", recovery / "unauthenticated.cms", recipient, PROFILE_ERROR),
        ):
            destination = recovery / f"{name}.sqlite3"
            before = set(recovery.iterdir())
            with pytest.raises(ValueError, match=error):
                _restore(openssl, artifact, identity, destination, snapshot_hash)
            assert not destination.exists()
            assert set(recovery.iterdir()) == before

        print(json.dumps({
            "status": "passed", "scope": "local-separation-only", "openssl": version,
            "sqlite": sqlite3.sqlite_version, "ciphertext_bytes": len(encrypted),
            "ciphertext_sha256": ciphertext_hash, "snapshot_sha256": snapshot_hash,
            "original_report_sha256": report_hash, "original_evidence_sha256": input_hash,
            "new_evidence_sha256": new_hash, "audit_events": len(store.audit()),
            "pre_snapshot_reports_restored": 1, "post_snapshot_reports_absent": 1,
            "latest_restored_source_completed_at": result["finished_at"],
            "simulated_source_loss_at": source_loss.isoformat(),
            "local_recovery_point_age_seconds": round(
                (source_loss - datetime.fromisoformat(result["finished_at"])).total_seconds(), 3),
            "local_restore_to_healthy_worker_seconds": round(local_restore_seconds, 3),
            "rejected": ["missing-key", "wrong-key", "tampered-tag", "unauthenticated"],
        }, sort_keys=True))
