# Live training progress monitor for the research console WebUI.
param(
    [string]$BaseUrl = "http://127.0.0.1:8765",
    [int]$IntervalSec = 3
)

$ErrorActionPreference = "Continue"
$Root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
$tokenPath = Join-Path $Root ".websec_local_token"
$token = (Get-Content $tokenPath -Raw).Trim()
$h = @{ Authorization = "Bearer $token" }
$logPath = Join-Path $Root "reports\web\train_job.log"

function Coalesce($Value, $Fallback) {
    if ($null -eq $Value -or $Value -eq "") { return $Fallback }
    return $Value
}

Write-Host "=== WebSec-AI training progress monitor ==="
Write-Host "Watching $BaseUrl  (Ctrl+C to stop)"
Write-Host ""

$lastKey = ""
while ($true) {
    try {
        $prog = Invoke-RestMethod -Uri "$BaseUrl/api/train/progress" -Headers $h
        $job = $prog.job
        $p = $prog.progress
        $key = "{0}|{1}|{2}|{3}|{4}" -f $job.job_id, $job.status, $p.status, $p.optimizer_step, $p.message
        $gpus = $null
        try { $gpus = Invoke-RestMethod -Uri "$BaseUrl/api/train/gpus" -Headers $h } catch {}

        if ($key -ne $lastKey) {
            $stamp = Get-Date -Format "HH:mm:ss"
            Write-Host "------------------------------------------------------------"
            Write-Host "[$stamp] job=$(Coalesce $job.job_id '—')"
            Write-Host ("status={0}  phase={1}  pipeline={2}  mode={3}" -f `
                (Coalesce $job.status '—'), `
                (Coalesce $p.phase '—'), `
                (Coalesce $job.pipeline (Coalesce $p.pipeline '—')), `
                (Coalesce $job.mode (Coalesce $p.mode '—')))
            Write-Host ("epochs={0}/{1}  step={2}/{3}  loss={4}  lr={5}" -f `
                (Coalesce $p.epoch '—'), `
                (Coalesce $p.total_epochs (Coalesce $job.epochs '—')), `
                (Coalesce $p.optimizer_step 0), `
                (Coalesce $p.total_optimizer_steps '—'), `
                (Coalesce $p.train_loss (Coalesce $p.step_train_loss '—')), `
                (Coalesce $p.learning_rate '—'))
            Write-Host ("progress={0}%  elapsed={1}s  eta={2}s" -f `
                (Coalesce $p.overall_progress '—'), `
                (Coalesce $p.elapsed_seconds '—'), `
                (Coalesce $p.estimated_remaining_seconds '—'))
            Write-Host ("message: {0}" -f (Coalesce $p.message ''))

            if ($gpus -and $gpus.gpus) {
                Write-Host ""
                Write-Host "GPUs:"
                foreach ($g in $gpus.gpus) {
                    $memUsed = if ($g.memory.used_bytes) { [math]::Round($g.memory.used_bytes / 1GB, 1) } else { "?" }
                    $memTot = if ($g.memory.total_bytes) { [math]::Round($g.memory.total_bytes / 1GB, 1) } else { "?" }
                    Write-Host ("  [{0}] {1}  util={2}%  vram={3}/{4} GB  temp={5}C  power={6}W" -f `
                        $g.index, $g.name, `
                        (Coalesce $g.utilization_percent 'n/a'), `
                        $memUsed, $memTot, `
                        (Coalesce $g.temperature_c 'n/a'), `
                        (Coalesce $g.power_watts 'n/a'))
                }
            }

            Write-Host ""
            Write-Host "--- log tail ---"
            if (Test-Path $logPath) {
                Get-Content $logPath -Tail 20
            } else {
                Write-Host "(no log yet)"
            }
            $lastKey = $key
        }
    } catch {
        Write-Host ("[{0}] monitor error: {1}" -f (Get-Date -Format "HH:mm:ss"), $_.Exception.Message)
    }
    Start-Sleep -Seconds $IntervalSec
}
