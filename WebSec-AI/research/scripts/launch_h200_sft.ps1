# Launch Qwen3.5 LoRA SFT on 2× NVIDIA H200 NVL (DDP).
# Usage (from WebSec-AI repo root):
#   .\research\scripts\launch_h200_sft.ps1
#   .\research\scripts\launch_h200_sft.ps1 -Config research/configs/experiments/qwen35_9b_knowledge_sft_h200.yaml
#   .\research\scripts\launch_h200_sft.ps1 -MaxSteps 5   # smoke
param(
    [string]$Config = "research/configs/experiments/qwen35_9b_combined_sft_h200.yaml",
    [int]$Nproc = 2,
    [int]$MaxSteps = 0,
    [string]$Python = ""
)

$ErrorActionPreference = "Stop"
$Root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
Set-Location $Root

if (-not $Python) {
    $candidates = @(
        "$env:LOCALAPPDATA\Programs\Python\Python314\python.exe",
        "C:\Program Files\Python311\python.exe",
        (Get-Command python -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source)
    )
    foreach ($c in $candidates) {
        if ($c -and (Test-Path $c)) { $Python = $c; break }
    }
}
if (-not $Python) { throw "Python not found. Pass -Python path\to\python.exe" }

$torchrun = Join-Path (Split-Path $Python -Parent) "Scripts\torchrun.exe"
if (-not (Test-Path $torchrun)) {
    $torchrun = Join-Path (Split-Path $Python -Parent) "torchrun.exe"
}
if (-not (Test-Path $torchrun)) {
    throw "torchrun not found next to $Python"
}

$trainScript = "research/scripts/train_qwen35_sft.py"
$argsList = @(
    "--nproc_per_node=$Nproc",
    $trainScript,
    "--config", $Config
)
if ($MaxSteps -gt 0) {
    $argsList += @("--max-steps", "$MaxSteps")
}

Write-Host "Python:  $Python"
Write-Host "Launch:  $torchrun $($argsList -join ' ')"
Write-Host "GPUs:    $Nproc × H200 NVL"
& $torchrun @argsList
exit $LASTEXITCODE
