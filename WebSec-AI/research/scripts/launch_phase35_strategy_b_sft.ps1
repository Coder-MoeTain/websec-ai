# Phase 3.5 Strategy B — fresh LoRA from Base (does not touch FROZEN or V2).
param(
    [string]$Config = "research/configs/experiments/websec_ai_qwen35_9b_strategy_b_sft.yaml",
    [double]$Epochs = 3,
    [string]$JobId = "phase35-strategy-b-sft",
    [switch]$SingleGpu
)
$ErrorActionPreference = "Stop"
$Root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
Set-Location $Root

$Python = "C:\Users\Administrator\AppData\Local\Programs\Python\Python314\python.exe"
if (-not (Test-Path $Python)) { throw "Python not found: $Python" }

# Preserve existing adapters
$Frozen = "models/finetuned/qwen35-9b-combined-sft-h200-FROZEN-ckpt1000"
$V2 = "models/finetuned/websec-ai-qwen35-9b-targeted-sft-v2"
if (-not (Test-Path $Frozen)) { throw "FROZEN missing — abort" }
if (-not (Test-Path $V2)) { Write-Warning "V2 path missing (ok if archived elsewhere): $V2" }

$env:USE_LIBUV = "0"
$env:WEBSEC_TRAIN_JOB_ID = $JobId
$env:CUDA_VISIBLE_DEVICES = "0"
# Single-GPU: do NOT set LOCAL_RANK (TRL/Accelerate may init torch.distributed and demand RANK).
foreach ($k in @("LOCAL_RANK","RANK","WORLD_SIZE","LOCAL_WORLD_SIZE","MASTER_ADDR","MASTER_PORT","GROUP_RANK","ROLE_RANK")) {
    Remove-Item "Env:$k" -ErrorAction SilentlyContinue
}

Write-Host "Strategy B single-GPU launch epochs=$Epochs job=$JobId"
Write-Host "Output experiment: websec-ai-qwen35-9b-strategy-b-sft (will not write FROZEN/V2)"
& $Python research/scripts/train_qwen35_sft.py --config $Config --epochs $Epochs --job-id $JobId
exit $LASTEXITCODE
