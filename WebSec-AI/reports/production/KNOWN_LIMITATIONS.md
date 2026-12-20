# Known limitations

- Binary classifier only; no CWE assignment from Detect.
- No OIDC/MFA.
- File-based job store (no DB).
- In-memory rate limits are single-process.
- Juliet inputs remain heavily truncated at max_sequence_length=256.
- GPU Docker profile requires host NVIDIA toolkit (NOT_VERIFIED; GPU image was not rebuilt in this pass).
- CPU image `websec-ai-console:local` built and a no-volume production container became healthy; host bind-mount `docker run` hung in this Windows Docker Desktop session.
- Dependency CVE scanning NOT_VERIFIED.
- Console auth sessions can persist to disk; live Command Center assessment sessions remain process-local.
- `production_ready` remains false until deployment verification, independent human GT, and multi-domain LIVE gates close.
- Live scanners are restricted to `http://127.0.0.1:3000`. sqlmap, dalfox, ffuf, and katana stay denied.
