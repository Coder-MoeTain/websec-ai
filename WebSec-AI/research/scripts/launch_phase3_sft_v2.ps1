# Phase 3 Targeted SFT V2 launcher (Windows H200).
# Sets USE_LIBUV=0 for PyTorch builds without libuv; falls back notes in comments.
param(
    [string]$Config = "research/configs/experiments/websec_ai_qwen35_9b_targeted_sft_v2.yaml",
    [int]$Nproc = 2,
    [double]$Epochs = 3,
    [string]$JobId = "phase3-targeted-sft-v2",
    [switch]$SingleGpu
)

$ErrorActionPreference = "Stop"
$Root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
Set-Location $Root

$Python = "C:\Users\Administrator\AppData\Local\Programs\Python\Python314\python.exe"
if (-not (Test-Path $Python)) { throw "Python not found: $Python" }

$env:USE_LIBUV = "0"
$env:WEBSEC_TRAIN_JOB_ID = $JobId

if ($SingleGpu -or $Nproc -le 1) {
    $env:CUDA_VISIBLE_DEVICES = "0"
    $env:WORLD_SIZE = "1"
    $env:LOCAL_RANK = "0"
    Write-Host "Single-GPU launch (CUDA:0) epochs=$Epochs"
    & $Python research/scripts/train_qwen35_sft.py --config $Config --epochs $Epochs --job-id $JobId
    exit $LASTEXITCODE
}

$env:CUDA_VISIBLE_DEVICES = "0,1"
Write-Host "DDP launch nproc=$Nproc USE_LIBUV=$env:USE_LIBUV epochs=$Epochs"
& $Python -m torch.distributed.run --nproc_per_node=$Nproc research/scripts/train_qwen35_sft.py --config $Config --epochs $Epochs --job-id $JobId
exit $LASTEXITCODE
