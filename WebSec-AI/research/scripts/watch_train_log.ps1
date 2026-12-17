# Live training log + progress for the research console.
param(
    [string]$BaseUrl = "http://127.0.0.1:8765",
    [int]$IntervalSec = 3
)

$ErrorActionPreference = "Continue"
$Root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
$token = (Get-Content (Join-Path $Root ".websec_local_token") -Raw).Trim()
$h = @{ Authorization = "Bearer $token" }
$logPath = Join-Path $Root "reports\web\train_job.log"

function Coalesce($Value, $Fallback) {
    if ($null -eq $Value -or $Value -eq "") { return $Fallback }
    return $Value
}

Write-Host "=== Live fine-tune log ==="
Write-Host "Watching $BaseUrl + $logPath"
Write-Host ""

$lastOffset = 0
$lastKey = ""
while ($true) {
    try {
        $prog = Invoke-RestMethod -Uri "$BaseUrl/api/train/progress" -Headers $h
        $job = $prog.job
        $p = $prog.progress
        $key = "{0}|{1}|{2}|{3}|{4}" -f $job.job_id, $job.status, $p.status, $p.optimizer_step, $p.message
        if ($key -ne $lastKey) {
            Write-Host "------------------------------------------------------------"
            Write-Host ("[{0}] job={1} status={2} phase={3}" -f (Get-Date -Format "HH:mm:ss"), (Coalesce $job.job_id '—'), (Coalesce $job.status '—'), (Coalesce $p.phase '—'))
            Write-Host ("epoch={0}/{1}  step={2}/{3}  loss={4}  lr={5}  progress={6}%" -f `
                (Coalesce $p.epoch '—'), `
                (Coalesce $p.total_epochs (Coalesce $job.epochs '—')), `
                (Coalesce $p.optimizer_step 0), `
                (Coalesce $p.total_optimizer_steps '—'), `
                (Coalesce $p.train_loss (Coalesce $p.step_train_loss '—')), `
                (Coalesce $p.learning_rate '—'), `
                (Coalesce $p.overall_progress '—'))
            Write-Host ("message: {0}" -f (Coalesce $p.message ''))
            $lastKey = $key
        }

        if (Test-Path $logPath) {
            $lines = Get-Content $logPath -ErrorAction SilentlyContinue
            if ($null -eq $lines) { $lines = @() }
            if ($lines -isnot [System.Array]) { $lines = @($lines) }
            if ($lines.Count -lt $lastOffset) { $lastOffset = 0 }
            if ($lines.Count -gt $lastOffset) {
                $chunk = $lines[$lastOffset..($lines.Count - 1)]
                foreach ($line in $chunk) { Write-Host $line }
                $lastOffset = $lines.Count
            }
        }

        if ($job.status -in @("completed", "failed", "cancelled", "abandoned")) {
            Write-Host ""
            Write-Host ("=== training ended: {0} (returncode={1}) ===" -f $job.status, (Coalesce $job.returncode 'n/a'))
            break
        }
    } catch {
        Write-Host ("[{0}] monitor error: {1}" -f (Get-Date -Format "HH:mm:ss"), $_.Exception.Message)
    }
    Start-Sleep -Seconds $IntervalSec
}
