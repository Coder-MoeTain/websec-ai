# Windows environment setup. Installs the CPU PyTorch wheel so dataset
# preparation and CPU training do not require an NVIDIA driver.
# Apple Silicon users should run setup.sh instead.
$ErrorActionPreference = "Stop"
Set-Location -Path $PSScriptRoot

$python = $env:PYTHON
if (-not $python) {
    $python = "py"
}

& $python -3 -m venv .venv
$pip = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
& $pip -m pip install --upgrade pip
# The CPU index serves torch; PyPI serves every other pinned package.
& $pip -m pip install -r requirements.txt --index-url https://download.pytorch.org/whl/cpu --extra-index-url https://pypi.org/simple
Write-Host "Environment ready. Activate it with: .\.venv\Scripts\Activate.ps1"
