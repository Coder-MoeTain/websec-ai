# Windows deployment and authorized lab assessments

This guide adds a supported Windows launch path without changing the existing
research pipeline, datasets, or model checkpoints.

## Requirements

- Windows 10/11 or Windows Server with PowerShell 5.1+.
- Python 3.11 or 3.12 available as py.
- CPU-only or a compatible NVIDIA driver and CUDA 12.8 PyTorch wheel.

## Install

Run from the WebSec-AI directory:

    Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
    .\setup.ps1 -CpuOnly
    .\.venv\Scripts\Activate.ps1

Omit -CpuOnly when installing the CUDA-enabled environment. To install the
Qwen3.5 inference stack as well, use the CUDA path with -InstallAI:

    .\\setup.ps1 -InstallAI

The AI inference path requires the local Qwen3.5-9B-Base files and the
Strategy-E LoRA adapter at the repository's pinned SHA-256. The repository does
not contain these large model artifacts; place the authorized model files in
the paths recorded in research/practical/task_6_23/paths.py. Do not substitute
an unverified adapter.

## Start safely

    .\run-windows.ps1

The launcher binds to 127.0.0.1, requires API authentication, disables
unauthenticated access, disables live model inference, and keeps live scanning
off by default. It creates and prints a random ephemeral admin API token if
WEBSEC_API_TOKEN is not already set. Keep the token private; it exists only in
the current PowerShell process unless you set it persistently yourself.

## Passive/static plus authorized local lab testing

Enable the local AI review feature after installing its dependencies and
placing the verified model files:

    .\\run-windows.ps1 -EnableAI

Check authenticated GET /api/ai/status before submitting source to POST
/api/ai/analyze (or the compatibility POST /api/detect). AI findings are
suggestions only; every item is marked as requiring human review and none is
automatically confirmed. Model loading requires CUDA. 16–24 GB cards use the
4-bit NF4 loading path; larger GPUs use BF16. Unsupported Windows
bitsandbytes builds or missing model files are reported as not-ready rather
than silently falling back to a different model.

Start the console with the live scanner feature explicitly enabled:

    .\run-windows.ps1 -EnableLabLiveScan

This flag only opens the feature gate. It does not authorize a scan. Each
live assessment still requires a fresh, session-bound user authorization record.
The existing policy restricts live targets to http://127.0.0.1:3000/ and
permitted low-impact tool modes. Public hosts, alternate ports, exploitation,
brute force, denial-of-service, and intrusive modes remain denied. ZAP is
passive-only; Nmap is limited to the designated lab port; Nuclei is restricted
to selected non-intrusive templates. Do not change the allowlist to public
targets.

For production-style fail-closed operation, set WEBSEC_PRODUCTION=1 before
launching. Production mode forces live scanning and inference off, regardless
of the launcher flag.

## Verification

    .\run-windows.ps1 -RunTests
    python -m pytest tests/test_lab_scope_and_production.py tests/test_lab_authz_boundary.py

The first command runs portable Windows entrypoint contract tests. The second
runs existing authorization and containment tests and requires all project
dependencies. A passing contract test does not claim scanners or a live target
were executed.

## Release boundary

The production readiness matrix remains authoritative. Windows launch support
does not make production_ready true, does not close independent human-ground-
truth or multi-domain validation gates, and does not certify a GPU image. Run
the complete test suite and documented local lab acceptance checks on the
target Windows host before promoting a release.
