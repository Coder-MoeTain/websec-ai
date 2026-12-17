# V12.3 disaster recovery — December 10, 2026

The authenticated encrypted restore passed on Windows using a synthetic assessment database. Off-host restore is **blocked and was not run**: no independent backup destination/recovery host or independent deployment key custody was supplied. The local backup-media and key directories were on the same host and were not a test of site loss. No production data was used and no target was contacted.

## Local drill

Run the existing opt-in test with OpenSSL 3:

```powershell
$env:WEBSEC_TEST_OPENSSL = 'C:\Program Files\Git\mingw64\bin\openssl.exe'
python -m pytest -o addopts= -q -s tests/test_v122_encrypted_recovery.py
```

One test passed, none skipped, in 3.47 s (Python 3.12.10, SQLite 3.49.1, OpenSSL 3.5.4). The real CLI worker completed an offline HAR job while a reader held an older SQLite WAL view open. The online backup captured the committed report and audit. OpenSSL encrypted the snapshot as DER CMS `AuthEnvelopedData` using AES-256-GCM and RSA-3072 OAEP/SHA-256. Only ciphertext went to the local media directory. The source and plaintext snapshot were removed before restore.

The received ciphertext hash matched. Missing or wrong key, a modified GCM tag, and a valid but unauthenticated AES-CBC CMS envelope all failed without publishing SQLite or leaving a plaintext file. The successful restore checked the CMS profile, successful authenticated decryption, and the independently expected plaintext digest before invoking the restore CLI. It preserved the original report, HAR digest, record lineage and exact audit history. The old heartbeat was absent; a fresh worker published one distinct report and became healthy. SQLite integrity and foreign-key checks passed with six audit events after the new job.

The 37,470-byte ciphertext digest was `2e4d1e8da965d51995410ae27b8d03401fc025a5278e70f11433669beb86f722`; digests and raw measurement values are in [disaster_recovery.json](../reports/v12_3/disaster_recovery.json). The fixture's databases, ciphertext and ephemeral keys were removed by the test. No production backup was created.

### Measurements, not production objectives

- **Local recovery point:** the pre-snapshot completed report was recovered; one deliberately committed post-snapshot report and its audit were absent. The newest recovered source report completed at `09:44:48.818555Z`; simulated source loss was recorded at `09:44:49.786282Z`. That is **0.968 s of recovered report age** in this fixture, not a backup cadence or production RPO.
- **Local restore interval:** **1.109 s** from copying preselected local media to validated SQLite and a healthy worker after a fresh job. It excludes incident detection, failover coordination, retrieval from a remote site, key release, and console or ingress cutover. It is not production RTO.
- Off-host observed RPO/RTO are unavailable. No deployment RPO/RTO targets were supplied or assumed.

## Run the independent-site drill

1. Provision an isolated, disposable source and recovery environment with matching release software and UTC clocks; do not attach the live application database or use production records. Record the approved RPO/RTO objectives, backup schedule, expected custody release process and restore operator. Use an approved independent backup destination and a recovery host that cannot read the source database. Keep recipient private key custody separate from backup storage, and make the recipient public certificate available to the backup process.
2. Process a known offline fixture before the snapshot. Record its job ID, report/evidence digests, audit markers and commit time. Point `WEBSEC_PASSIVE_DB` at the synthetic live queue and run `python -m src.pilot.passive_cli backup <private-staging-directory>/snapshot.sqlite3`. Do not copy the main SQLite file while WAL may contain committed writes. Encrypt the snapshot with the same profile exercised by the test:

   ```text
   openssl cms -encrypt -binary -outform DER -aes-256-gcm -in snapshot.sqlite3 -out assessment.cms -recip recipient.crt.pem -keyopt rsa_padding_mode:oaep -keyopt rsa_oaep_md:sha256
   ```

3. Transfer ciphertext and an authenticated manifest to the backup site using the deployment's approved storage workflow. Record completed upload time, backup generation, size, ciphertext and plaintext SHA-256, release/schema, and fixture watermark. Verify that only authorized recovery principals can retrieve it and that retained generations can be selected. CMS recipient encryption does not prove sender identity: authenticate the manifest with a trusted signing identity or verify it through an independent trusted channel. Remove temporary plaintext using the environment's approved private storage procedure and leave keys off backup media.
4. Commit a second identifiable fixture after that backup. Declare simulated source loss, record its UTC time and remove recovery access to the source. Start elapsed RTO timing at declaration; include retrieval, key release, verification, restoring and service validation. On the recovery host select the retained generation, record its actual retrieval, and obtain the decryption key through independent custody. Verify the manifest and ciphertext hash. Use `openssl cms -cmsout -print -noout -inform DER -in assessment.cms` to identify `AuthEnvelopedData` and `aes-256-gcm`. Require successful authenticated `openssl cms -decrypt -binary -inform DER -in assessment.cms -recip recipient.crt.pem -inkey recipient.key.pem` plus a matching manifest plaintext digest **before** handing any bytes to SQLite. Follow the test's buffering behavior: do not pipe unchecked decrypt output into restore, even if OpenSSL has emitted bytes.
5. In private scratch space, run `python -m src.pilot.passive_cli restore <verified-snapshot> <fresh-database>`; no destination should exist yet. Verify SQLite integrity and foreign keys, report/evidence digests and audit continuity through the pre-snapshot marker, absence of the post-snapshot marker, and absence of the old heartbeat. Start the isolated worker with the restored path, run a new offline job, and verify health/report access through the intended recovery console. Record the service-validation timestamp. Confirm missing/wrong key and tampered-ciphertext attempts never publish a database. Any live cutover would be separate from this drill.
6. Report observed recovery point age from the source-loss timestamp and latest verified recovered write watermark, along with missing jobs/events and backup age. Report elapsed time from simulated incident declaration through successful recovery service validation, with stage timings for site retrieval, key release, restore and validation. Compare each value with the approved RPO/RTO and retain sanitized logs/manifests without retaining keys or plaintext.
