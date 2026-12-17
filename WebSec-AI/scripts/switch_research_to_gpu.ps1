$ErrorActionPreference = 'Stop'

# Switch the existing local research console, without starting a training job.
$project = 'websec-research'
$cpu = "$project-websec-cpu-1"
$gpu = "$project-websec-gpu-1"
$keys = @('WEBSEC_API_TOKEN', 'WEBSEC_API_ROLE', 'WEBSEC_HOST_PORT')
$previous = @{}
$cpuStopped = $false
$gpuStarted = $false

Push-Location (Split-Path -Parent $PSScriptRoot)
try {
    foreach ($key in $keys) {
        $previous[$key] = [Environment]::GetEnvironmentVariable($key, 'Process')
    }

    $running = @(docker top $cpu -eo pid,args)
    if ($LASTEXITCODE -ne 0) { throw 'The local CPU console must be running before switching.' }
    if ($running -match 'src\.training\.') {
        throw 'Training or evaluation is still running. Wait for it to finish before switching.'
    }

    docker image inspect "${project}-websec-gpu:latest" --format '{{.Id}}' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Build the GPU Compose profile before switching.' }
    $info = (docker inspect $cpu | ConvertFrom-Json)[0]
    if ($LASTEXITCODE -ne 0 -or $info.Config.Labels.'com.docker.compose.project' -ne $project) {
        throw 'Unexpected console deployment.'
    }
    foreach ($key in @('WEBSEC_API_TOKEN', 'WEBSEC_API_ROLE')) {
        $entry = $info.Config.Env | Where-Object { $_.StartsWith("$key=") }
        if ([string]::IsNullOrWhiteSpace($entry)) { throw "Cannot preserve $key." }
        [Environment]::SetEnvironmentVariable($key, $entry.Substring($key.Length + 1), 'Process')
    }
    $port = $info.HostConfig.PortBindings.'8765/tcp'[0].HostPort
    if (-not $port) { throw 'Cannot determine the local console port.' }
    $env:WEBSEC_HOST_PORT = $port
    $headers = @{ Authorization = "Bearer $env:WEBSEC_API_TOKEN" }
    $evaluation = Invoke-RestMethod -Uri "http://127.0.0.1:$port/api/evaluate/status" -Headers $headers -TimeoutSec 10
    if ($evaluation.status -eq 'running') {
        # Evaluation runs in the console process. A prior container's thread
        # cannot survive a restart, even if its status file still says running.
        if (-not $evaluation.started_at -or
            [DateTimeOffset]$evaluation.started_at -ge [DateTimeOffset]$info.State.StartedAt) {
            throw 'Training or evaluation is still running. Wait for it to finish before switching.'
        }
    }

    # Check again immediately before stopping the CPU console.
    $running = @(docker top $cpu -eo pid,args)
    if ($LASTEXITCODE -ne 0 -or $running -match 'src\.training\.') {
        throw 'The CPU console is busy or its process status is unavailable.'
    }
    docker stop $cpu | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not stop the CPU console.' }
    $cpuStopped = $true

    docker compose -p $project --profile gpu up -d --no-deps --no-build --wait --wait-timeout 60 websec-gpu
    if ($LASTEXITCODE -ne 0) { throw 'The GPU console failed to start.' }
    docker exec $gpu python -c "import torch; assert torch.cuda.is_available(); print(torch.cuda.get_device_name(0))"
    if ($LASTEXITCODE -ne 0) { throw 'The GPU console is running but CUDA is unavailable.' }
    $gpuStarted = $true
    Write-Output "GPU console ready at http://127.0.0.1:$port/. No training was started."
} finally {
    if ($cpuStopped -and -not $gpuStarted) {
        docker compose -p $project --profile gpu stop websec-gpu
        docker start $cpu
        if ($LASTEXITCODE -ne 0) { Write-Warning 'The CPU console did not restart automatically.' }
    }
    foreach ($key in $previous.Keys) {
        [Environment]::SetEnvironmentVariable($key, $previous[$key], 'Process')
    }
    Pop-Location
}
