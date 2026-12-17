# Known limitations

- Binary classifier only; no CWE assignment from Detect.
- No OIDC/MFA.
- File-based job store (no DB).
- In-memory rate limits are single-process.
- Juliet inputs remain heavily truncated at max_sequence_length=256.
- GPU Docker profile requires host NVIDIA toolkit (NOT_VERIFIED unless built here).
- Dependency CVE scanning NOT_VERIFIED.
