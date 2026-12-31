# Start the WebSec-AI console on Windows.
# Active lab scanner feature is opt-in and remains authorization-bound per session.
[CmdletBinding()]
param(
    [switch]$EnableLabLiveScan,
    [switch]$EnableAI,
    [switch]$RunTests,
    [int]$Port = 8765
)
$ErrorActionPreference = "Stop"
Set-Location -Path $PSScriptRoot
$python = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $python)) { throw "Virtual environment not found. Run .\setup.ps1 (or .\setup.ps1 -CpuOnly) first." }
if ($Port -lt 1024 -or $Port -gt 65535) { throw "Port must be between 1024 and 65535." }
if (-not $env:WEBSEC_API_TOKEN) {
    $bytes = New-Object byte[] 32
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($bytes)
    $rng.Dispose()
    $env:WEBSEC_API_TOKEN = [Convert]::ToBase64String($bytes)
    Write-Warning "Generated an ephemeral admin API token for this PowerShell session."
    Write-Host "Token: $($env:WEBSEC_API_TOKEN)"
}
$env:WEBSEC_API_ROLE = "admin"
$env:WEBSEC_REQUIRE_AUTH = "1"
$env:WEBSEC_OPEN_ACCESS = "0"
$env:WEBSEC_ALLOW_PUBLIC_BIND = "0"
$env:WEBSEC_CC_ALLOW_LIVE_INFER = "0"
$env:WEBSEC_AI_ENABLE = if ($EnableAI) { "1" } else { "0" }
$env:WEBSEC_CC_ALLOW_LIVE_SCAN = if ($EnableLabLiveScan) { "1" } else { "0" }
if ($RunTests) {
    & $python -m pytest tests/test_windows_entrypoint_contract.py
    if ($LASTEXITCODE -ne 0) { throw "Windows entrypoint tests failed." }
    Write-Host "Windows contract tests passed."
    return
}
Write-Host "WebSec-AI console: http://127.0.0.1:$Port"
Write-Host "AI source review feature: $($env:WEBSEC_AI_ENABLE)"
Write-Host "Live lab scanner feature: $($env:WEBSEC_CC_ALLOW_LIVE_SCAN)"
Write-Host "Scanner execution still requires fresh session-bound user authorization and the designated local lab scope."
& $python -m src.web --host 127.0.0.1 --port $Port
exit $LASTEXITCODE
