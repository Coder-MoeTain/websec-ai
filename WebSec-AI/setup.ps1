# Windows environment setup.
# Default: CUDA PyTorch (needed for NVIDIA GPUs including RTX 50-series / Blackwell).
# Use -CpuOnly for machines without an NVIDIA GPU.
param(
    [switch]$CpuOnly,
    [switch]$InstallAI
)

$ErrorActionPreference = "Stop"
Set-Location -Path $PSScriptRoot

$python = $env:PYTHON
if (-not $python) {
    $python = "py"
}

& $python -3 -m venv .venv
$pip = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
& $pip -m pip install --upgrade pip

if ($CpuOnly) {
    Write-Host "Installing CPU PyTorch wheel..."
    & $pip -m pip install -r requirements.txt --index-url https://download.pytorch.org/whl/cpu --extra-index-url https://pypi.org/simple
} else {
    Write-Host "Installing CUDA 12.8 PyTorch wheel for GPU training..."
    & $pip -m pip install -r requirements.txt --extra-index-url https://download.pytorch.org/whl/cu128
    # Ensure torch itself comes from the CUDA index even if an older CPU build was present.
    & $pip -m pip uninstall -y torch
    & $pip -m pip install "torch>=2.7.0" --index-url https://download.pytorch.org/whl/cu128
}

if ($InstallAI) {
    if ($CpuOnly) {
        throw "Qwen3.5 AI inference requires a supported NVIDIA CUDA GPU. Do not combine -InstallAI with -CpuOnly."
    }
    Write-Host "Installing Qwen3.5 AI inference dependencies..."
    & $pip -m pip install -r requirements-qwen35.txt
    if ($LASTEXITCODE -ne 0) { throw "Qwen3.5 dependency installation failed." }
}

Write-Host "Environment ready. Activate it with: .\.venv\Scripts\Activate.ps1"
& $pip -c "import torch; print('torch', torch.__version__, 'cuda', torch.cuda.is_available(), torch.version.cuda)"
